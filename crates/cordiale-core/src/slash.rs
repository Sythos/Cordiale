//! Slash commands typed in the compose line, following Cicchetto's grammar
//! (`cicchetto/src/lib/slashCommands.ts`). Views Cordiale answers locally
//! (`/links`, `/list`, `/archive`, ...) and the commands answered on the
//! reply screen (`/whois`, `/who`, ...) are recognized before this parser.
//! User aliases are expanded first, by [`expand_aliases`].

use std::collections::{BTreeSet, HashMap};

/// One parsed slash command. `None` from [`parse`] means the line isn't a
/// command at all and goes out as a plain message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlashCommand {
    /// `//text`: a message that starts with a slash, sent as typed minus
    /// the escaping one.
    Say(String),
    /// `/me <text>`: a CTCP ACTION in the open window.
    Action(String),
    /// `/msg <nick> <text>`, and the services shortcuts (`/ns identify`).
    Msg { target: String, text: String },
    /// A bare services shortcut (`/cs`, `/ns`, etc.) opens the service
    /// console and requests its help output.
    ServiceConsole(String),
    /// `/notice <target> <text>`.
    Notice { target: String, text: String },
    /// `/query [nick]`: opens a private window, or closes the open one.
    Query(Option<String>),
    /// `/join <#chan>[,<#chan>...] [key]`.
    Join {
        channels: String,
        key: Option<String>,
    },
    /// `/part [#chan] [reason]`, the open channel by default.
    Part {
        channel: Option<String>,
        reason: Option<String>,
    },
    /// `/cycle [#chan] [reason]`: part, then join again.
    Cycle {
        channel: Option<String>,
        reason: Option<String>,
    },
    /// `/topic [#chan] <text>`.
    TopicSet {
        channel: Option<String>,
        text: String,
    },
    /// `/topic [#chan] -delete`.
    TopicClear { channel: Option<String> },
    /// `/topic [#chan]` with no text: shows the current topic.
    TopicShow { channel: Option<String> },
    /// `/mode [#chan]` with no modes: shows the channel's current modes.
    ModeShow { channel: Option<String> },
    /// `/nick <nick>`.
    Nick(String),
    /// `/away [reason]`: sets away with a reason, or comes back without.
    Away(Option<String>),
    /// `/ctcp <target> <VERB> [args]`, verb upper-cased.
    Ctcp {
        target: String,
        verb: String,
        args: Option<String>,
    },
    /// `/ping <target>`: a CTCP PING.
    Ping(String),
    /// `/op`, `/deop`, `/voice`, `/devoice` with one or more nicks.
    NickModes {
        verb: &'static str,
        nicks: Vec<String>,
    },
    /// `/kick <nick> [reason]`.
    Kick { nick: String, reason: String },
    /// `/kb <nick> [reason]` (`/kickban`): bans with the default ban type
    /// and then kicks; when the mask can't be built, does neither.
    KickBan { nick: String, reason: String },
    /// `/ban <mask-or-nick>`.
    Ban(String),
    /// `/unban <mask>`.
    Unban(String),
    /// `/mode [target] <modes> [params]`, the open channel by default.
    Mode {
        target: Option<String>,
        modes: String,
        params: Vec<String>,
    },
    /// `/umode <modes>`.
    Umode(String),
    /// Bare `/umode`: opens the user-mode view of the active network.
    UmodeShow,
    /// `/names [#chan]`.
    Names(Option<String>),
    /// A raw IRC line: `/quote`, and the operator verbs built on it
    /// (`/kill`, `/stats`, `/rehash`).
    Raw(String),
    /// `/oper <name> <password>`. The password must never be logged.
    Oper { name: String, password: String },
    /// `/connect <network>`.
    Connect(String),
    /// `/disconnect [network] [reason]`: parks the network.
    Disconnect {
        network: Option<String>,
        reason: Option<String>,
    },
    /// `/reconnect [network] [reason]`: parks, then connects again.
    Reconnect {
        network: Option<String>,
        reason: Option<String>,
    },
    /// `/quit [reason]`: parks every network, then signs out.
    Quit(Option<String>),
    /// `/hilight <pattern>` or `/dehilight <pattern>`.
    Highlight { add: bool, pattern: String },
    /// `/ignore <mask> [text pattern]` or `/unignore <mask> [text pattern]`:
    /// the pattern is the rest of the line, interior spaces kept, and none
    /// is the plain mask rule (protocol v31).
    Ignore {
        add: bool,
        mask: String,
        text_pattern: Option<String>,
    },
    /// `/np`: shares the radio's current track as an action.
    NowPlaying,
    /// `/notify <nick...>`.
    Notify(Vec<String>),
    /// `/beep [sound]`: shows or sets the notification sound other devices
    /// play.
    Beep(Option<String>),
    /// `/alias <name> <expansion>`: defines or replaces a user alias.
    AliasDefine { name: String, expansion: String },
    /// `/unalias <name>`.
    Unalias(String),
    /// `/ame <text>` (an action) or `/amsg <text>` in every joined channel
    /// of the network.
    FanOut { action: bool, text: String },
    /// A known command with missing or malformed arguments; carries its
    /// syntax for the hint.
    Usage(&'static str),
    /// A command Cordiale doesn't know, as typed (`/frobnicate`).
    Unknown(String),
    /// `/e2e pair|join|accept|decline|code|cancel`: the X1 pairing of a new device.
    E2ePair(E2ePairAction),
    /// `/e2e devices|revoke|reset`: the management of the own devices.
    E2eManage(E2eManageAction),
}

/// The step of `/e2e` for the pairing flow. `Debug` hides the link and the
/// code, so no log line holds them.
#[derive(Clone, PartialEq, Eq)]
pub enum E2ePairAction {
    /// `/e2e pair`: open a rendezvous and show the pairing link.
    Start,
    /// `/e2e join <link>`: join with the link or the code of the creator.
    Join(String),
    /// `/e2e code <nn>`: type the two-digit code to confirm.
    Code(String),
    /// `/e2e cancel`.
    Cancel,
    /// `/e2e accept`: join with the pairing offer of another session of the
    /// account. It is the same action as Accept in the offer window. The code
    /// check still follows.
    Accept,
    /// `/e2e decline`: drop the pairing offer. It is the same action as
    /// Dismiss in the offer window.
    Decline,
}

impl std::fmt::Debug for E2ePairAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Start => "E2ePairAction::Start",
            Self::Join(_) => "E2ePairAction::Join(..)",
            Self::Code(_) => "E2ePairAction::Code(..)",
            Self::Cancel => "E2ePairAction::Cancel",
            Self::Accept => "E2ePairAction::Accept",
            Self::Decline => "E2ePairAction::Decline",
        })
    }
}

/// The step of `/e2e` for the own devices and the own identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum E2eManageAction {
    /// `/e2e devices`: show the ids of the own devices.
    Devices,
    /// `/e2e revoke <did>`: revoke the own device with this id.
    Revoke(String),
    /// `/e2e reset`: ask the user to confirm the reset of the identity.
    Reset,
    /// `/e2e reset yes`: the answer to the question. It resets the identity.
    ResetConfirm,
    /// `/e2e forget`: ask the user to confirm that this device drops its keys
    /// of a replaced identity. The server keeps its identity.
    Forget,
    /// `/e2e forget yes`: the answer to the question. It removes only the
    /// keys on this device, so a pairing can give the device the identity of
    /// the server.
    ForgetConfirm,
    /// `/e2e channel`: turn on E2E for the open channel. The channel gets an
    /// encrypted window next to the plain one.
    Channel,
}

/// Whether `name` is a channel rather than a nick.
pub fn is_channel(name: &str) -> bool {
    name.starts_with(['#', '&', '!', '+'])
}

/// Whether `name` is only a channel prefix and is not a complete channel
/// name. `#` and `&` are complete names when `chantypes`, the CHANTYPES
/// value of the network, has the prefix. An empty `chantypes` means that the
/// value is unknown, so both are accepted. A bare `!` or `+` is never a
/// complete name.
pub fn is_incomplete_channel(name: &str, chantypes: &[String]) -> bool {
    if !is_channel(name) || name.chars().count() != 1 {
        return false;
    }
    let allowed = chantypes.is_empty() || chantypes.iter().any(|types| types.contains(name));
    !(matches!(name, "#" | "&") && allowed)
}

/// Whether `target` looks like a channel addressed at one or more membership
/// levels, using the usual IRC PREFIX symbols until the network snapshot is
/// available. The UI worker re-checks the target against the network's actual
/// PREFIX data before building the request; this predicate only keeps the
/// pure `/msg` grammar from mistaking `@#channel` for a nick.
pub fn is_statusmsg_target(target: &str) -> bool {
    const DEFAULT_PREFIXES: [char; 5] = ['~', '&', '@', '%', '+'];

    for (offset, character) in target.char_indices() {
        if !DEFAULT_PREFIXES.contains(&character) {
            break;
        }
        let remainder = &target[offset + character.len_utf8()..];
        if is_channel(remainder) {
            return true;
        }
    }
    false
}

/// Whether `nick` is an IRC services bot (`NickServ`, `ChanServ`, ...);
/// messages to them don't open a private window.
pub fn is_service_nick(nick: &str) -> bool {
    nick.len() > 4 && nick.to_ascii_lowercase().ends_with("serv")
}

/// Splits off the first word; the remainder keeps its inner spacing.
fn split_word(text: &str) -> (&str, &str) {
    let text = text.trim_start();
    match text.find(char::is_whitespace) {
        Some(end) => (&text[..end], text[end..].trim()),
        None => (text, ""),
    }
}

fn non_empty(text: &str) -> Option<String> {
    (!text.is_empty()).then(|| text.to_string())
}

/// `[#chan] [reason]`: a leading channel names the target, anything else
/// starts the reason.
fn channel_reason(args: &str) -> (Option<String>, Option<String>) {
    let (first, rest) = split_word(args);
    if is_channel(first) {
        (Some(first.to_string()), non_empty(rest))
    } else {
        (None, non_empty(args))
    }
}

/// `[network] [reason]`: the first word, when present, is always the
/// network.
fn network_reason(args: &str) -> (Option<String>, Option<String>) {
    let (first, rest) = split_word(args);
    (non_empty(first), non_empty(rest))
}

fn words(args: &str) -> Vec<String> {
    args.split_whitespace().map(str::to_string).collect()
}

/// `/join` targets: a bare head gets a `#`, further comma-separated
/// entries must carry their own sigil.
fn join_channels(list: &str, chantypes: &[String]) -> Option<String> {
    let mut channels = list.split(',');
    let head = channels.next().filter(|head| !head.is_empty())?;
    let mut joined = if is_incomplete_channel(head, chantypes) {
        return None;
    } else if is_channel(head) {
        head.to_string()
    } else {
        format!("#{head}")
    };
    for channel in channels {
        if !is_channel(channel) || is_incomplete_channel(channel, chantypes) {
            return None;
        }
        joined.push(',');
        joined.push_str(channel);
    }
    Some(joined)
}

fn service_nick(verb: &str) -> Option<&'static str> {
    Some(match verb {
        "cs" => "ChanServ",
        "ns" => "NickServ",
        "ms" => "MemoServ",
        "os" => "OperServ",
        "hs" => "HelpServ",
        "rs" => "RootServ",
        _ => return None,
    })
}

/// Parses a compose-line entry. `None` for anything that isn't a slash
/// command. The CHANTYPES value of the network is unknown here.
pub fn parse(input: &str) -> Option<SlashCommand> {
    parse_for_network(input, &[])
}

/// [`parse`] for a network with the CHANTYPES value `chantypes` (empty when
/// unknown).
pub fn parse_for_network(input: &str, chantypes: &[String]) -> Option<SlashCommand> {
    use SlashCommand::*;

    let line = input.trim();
    let rest = line.strip_prefix('/')?;
    if rest.starts_with('/') {
        return Some(Say(rest.to_string()));
    }
    let (verb, args) = split_word(rest);
    if verb.is_empty() {
        return None;
    }
    let verb = verb.to_ascii_lowercase();
    let command = match verb.as_str() {
        "me" => Action(args.to_string()),
        "msg" => {
            let (target, text) = split_word(args);
            let bare_channel_target = is_channel(target) && !is_statusmsg_target(target);
            if target.is_empty() || text.is_empty() || bare_channel_target {
                Usage("/msg <nick> <text>")
            } else {
                Msg {
                    target: target.to_string(),
                    text: text.to_string(),
                }
            }
        }
        "notice" => {
            let (target, text) = split_word(args);
            if target.is_empty() || text.is_empty() {
                Usage("/notice <target> <text>")
            } else {
                Notice {
                    target: target.to_string(),
                    text: text.to_string(),
                }
            }
        }
        "query" | "q" => match words(args).as_slice() {
            [] => Query(None),
            [nick] if !is_channel(nick) => Query(Some(nick.clone())),
            _ => Usage("/query <nick>"),
        },
        "join" | "j" => match args.split_whitespace().collect::<Vec<_>>().as_slice() {
            [list] => match join_channels(list, chantypes) {
                Some(channels) => Join {
                    channels,
                    key: None,
                },
                None => Usage("/join <#channel>[,<#channel>] [key]"),
            },
            [list, key] => match join_channels(list, chantypes) {
                Some(channels) => Join {
                    channels,
                    key: Some(key.to_string()),
                },
                None => Usage("/join <#channel>[,<#channel>] [key]"),
            },
            _ => Usage("/join <#channel>[,<#channel>] [key]"),
        },
        "part" => {
            let (channel, reason) = channel_reason(args);
            Part { channel, reason }
        }
        "cycle" => {
            let (channel, reason) = channel_reason(args);
            Cycle { channel, reason }
        }
        "topic" => {
            let (first, rest) = split_word(args);
            let (channel, text) = if is_channel(first) && first.len() > 1 {
                (Some(first.to_string()), rest)
            } else if first == "#" {
                // A bare `#` escapes a topic that starts with a channel name.
                (None, rest)
            } else {
                (None, args)
            };
            if text == "-delete" {
                TopicClear { channel }
            } else if text.is_empty() {
                TopicShow { channel }
            } else {
                TopicSet {
                    channel,
                    text: text.to_string(),
                }
            }
        }
        "nick" => match words(args).as_slice() {
            [nick] => Nick(nick.clone()),
            _ => Usage("/nick <nick>"),
        },
        "away" => {
            let reason = args.strip_prefix(':').unwrap_or(args).trim();
            Away(non_empty(reason))
        }
        "ctcp" => {
            let (target, rest) = split_word(args);
            let (ctcp_verb, ctcp_args) = split_word(rest);
            if target.is_empty() || ctcp_verb.is_empty() {
                Usage("/ctcp <target> <VERB> [args]")
            } else {
                Ctcp {
                    target: target.to_string(),
                    verb: ctcp_verb.to_ascii_uppercase(),
                    args: non_empty(ctcp_args),
                }
            }
        }
        "ping" => match words(args).as_slice() {
            [target] => Ping(target.clone()),
            _ => Usage("/ping <target>"),
        },
        "op" | "deop" | "voice" | "devoice" => {
            let nicks = words(args);
            let verb = match verb.as_str() {
                "op" => "op",
                "deop" => "deop",
                "voice" => "voice",
                _ => "devoice",
            };
            if nicks.is_empty() {
                Usage("/op <nick> [nick...]")
            } else {
                NickModes { verb, nicks }
            }
        }
        "kick" => {
            let (nick, reason) = split_word(args);
            if nick.is_empty() {
                Usage("/kick <nick> [reason]")
            } else {
                Kick {
                    nick: nick.to_string(),
                    reason: reason.to_string(),
                }
            }
        }
        "kb" | "kickban" => {
            let (nick, reason) = split_word(args);
            if nick.is_empty() {
                Usage("/kb <nick> [reason]")
            } else {
                KickBan {
                    nick: nick.to_string(),
                    reason: reason.to_string(),
                }
            }
        }
        "ban" | "unban" => match words(args).as_slice() {
            [mask] if verb == "ban" => Ban(mask.clone()),
            [mask] => Unban(mask.clone()),
            _ if verb == "ban" => Usage("/ban <nick-or-mask>"),
            _ => Usage("/unban <mask>"),
        },
        "mode" => {
            let parts = words(args);
            match parts.as_slice() {
                [first, rest @ ..] if first.starts_with(['+', '-']) => Mode {
                    target: None,
                    modes: first.clone(),
                    params: rest.to_vec(),
                },
                [target, modes, params @ ..] => Mode {
                    target: Some(target.clone()),
                    modes: modes.clone(),
                    params: params.to_vec(),
                },
                [] => ModeShow { channel: None },
                [channel] if is_channel(channel) => ModeShow {
                    channel: Some(channel.clone()),
                },
                _ => Usage("/mode [target] <modes> [params]"),
            }
        }
        "umode" => match words(args).as_slice() {
            [] => UmodeShow,
            [modes] => Umode(modes.clone()),
            _ => Usage("/umode [modes]"),
        },
        "names" => match words(args).as_slice() {
            [] => Names(None),
            [channel] => Names(Some(channel.clone())),
            _ => Usage("/names [#channel]"),
        },
        "quote" | "raw" => match non_empty(args) {
            Some(line) => Raw(line),
            None => Usage("/quote <raw IRC line>"),
        },
        "oper" => match words(args).as_slice() {
            [name, password] => Oper {
                name: name.clone(),
                password: password.clone(),
            },
            _ => Usage("/oper <name> <password>"),
        },
        "kill" => {
            let (nick, reason) = split_word(args);
            if nick.is_empty() {
                Usage("/kill <nick> [reason]")
            } else if reason.is_empty() {
                Raw(format!("KILL {nick}"))
            } else {
                Raw(format!("KILL {nick} :{reason}"))
            }
        }
        "stats" | "rehash" => {
            let raw_verb = verb.to_ascii_uppercase();
            let params = words(args);
            if params.is_empty() {
                Raw(raw_verb)
            } else {
                Raw(format!("{raw_verb} {}", params.join(" ")))
            }
        }
        "connect" => match words(args).as_slice() {
            [network] => Connect(network.clone()),
            _ => Usage("/connect <network>"),
        },
        "disconnect" => {
            let (network, reason) = network_reason(args);
            Disconnect { network, reason }
        }
        "reconnect" => {
            let (network, reason) = network_reason(args);
            Reconnect { network, reason }
        }
        "quit" => Quit(non_empty(args)),
        "e2e" => match words(args).as_slice() {
            [step] if step == "pair" => E2ePair(E2ePairAction::Start),
            [step] if step == "cancel" => E2ePair(E2ePairAction::Cancel),
            [step] if step == "accept" => E2ePair(E2ePairAction::Accept),
            [step] if step == "decline" => E2ePair(E2ePairAction::Decline),
            [step, link] if step == "join" => E2ePair(E2ePairAction::Join(link.clone())),
            [step, code] if step == "code" => E2ePair(E2ePairAction::Code(code.clone())),
            [step] if step == "devices" => E2eManage(E2eManageAction::Devices),
            [step, did] if step == "revoke" => E2eManage(E2eManageAction::Revoke(did.clone())),
            [step] if step == "reset" => E2eManage(E2eManageAction::Reset),
            [step, answer] if step == "reset" && answer == "yes" => {
                E2eManage(E2eManageAction::ResetConfirm)
            }
            [step] if step == "channel" => E2eManage(E2eManageAction::Channel),
            [step] if step == "forget" => E2eManage(E2eManageAction::Forget),
            [step, answer] if step == "forget" && answer == "yes" => {
                E2eManage(E2eManageAction::ForgetConfirm)
            }
            _ => Usage(
                "/e2e pair | join <link> | accept | decline | code <nn> | cancel | devices | revoke <id> | channel | reset | forget",
            ),
        },
        "hilight" | "highlight" | "dehilight" => match non_empty(args) {
            Some(pattern) => Highlight {
                add: verb != "dehilight",
                pattern,
            },
            None => Usage("/hilight <pattern>"),
        },
        "ignore" | "unignore" => {
            // The mask is the first token (a mask never holds whitespace);
            // the text pattern is the raw remainder, since its spacing is
            // part of what it matches.
            let rest = args.trim();
            match rest.split_once(char::is_whitespace) {
                _ if rest.is_empty() => Usage("/ignore <nick!user@host> [text pattern]"),
                None => Ignore {
                    add: verb == "ignore",
                    mask: rest.to_string(),
                    text_pattern: None,
                },
                Some((mask, pattern)) => Ignore {
                    add: verb == "ignore",
                    mask: mask.to_string(),
                    text_pattern: non_empty(pattern.trim()),
                },
            }
        }
        "np" => NowPlaying,
        "beep" => match words(args).as_slice() {
            [] => Beep(None),
            [sound] => Beep(Some(sound.to_ascii_lowercase())),
            _ => Usage("/beep [sound]"),
        },
        "notify" | "watch" => {
            let nicks = words(args);
            if nicks.is_empty() {
                Usage("/notify <nick> [nick...]")
            } else {
                Notify(nicks)
            }
        }
        "alias" => {
            let (name, expansion) = split_word(args);
            let name = name.trim_start_matches('/').to_ascii_lowercase();
            let expansion = expansion.trim_start_matches('/');
            if name.is_empty() || expansion.is_empty() {
                Usage("/alias <name> <expansion>")
            } else {
                AliasDefine {
                    name,
                    expansion: expansion.to_string(),
                }
            }
        }
        "unalias" => match words(args).as_slice() {
            [name] => Unalias(name.trim_start_matches('/').to_ascii_lowercase()),
            _ => Usage("/unalias <name>"),
        },
        "ame" | "amsg" => match non_empty(args) {
            Some(text) => FanOut {
                action: verb == "ame",
                text,
            },
            None if verb == "ame" => Usage("/ame <text>"),
            None => Usage("/amsg <text>"),
        },
        other => match service_nick(other) {
            Some(service) if args.is_empty() => ServiceConsole(service.to_string()),
            Some(service) => Msg {
                target: service.to_string(),
                text: args.to_string(),
            },
            None => Unknown(format!("/{other}")),
        },
    };
    Some(command)
}

/// One command the compose line understands, for the command picker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandInfo {
    /// The main name, without the slash.
    pub name: &'static str,
    /// Other names that run the same command, without the slash.
    pub aliases: &'static [&'static str],
    /// The short syntax shown in the picker.
    pub syntax: &'static str,
    /// `true` when the UI answers the command before [`parse`] (views and
    /// reply screens), so [`parse`] reports it as unknown.
    pub local: bool,
}

const fn cmd(
    name: &'static str,
    aliases: &'static [&'static str],
    syntax: &'static str,
) -> CommandInfo {
    CommandInfo {
        name,
        aliases,
        syntax,
        local: false,
    }
}

const fn local_cmd(name: &'static str, syntax: &'static str) -> CommandInfo {
    CommandInfo {
        name,
        aliases: &[],
        syntax,
        local: true,
    }
}

/// Every command Cordiale runs: the ones [`parse`] knows and the ones the UI
/// answers itself. Keep it in step with [`parse`]; a test checks it.
pub const COMMANDS: &[CommandInfo] = &[
    cmd("me", &[], "/me <text>"),
    cmd("msg", &[], "/msg <nick> <text>"),
    cmd("notice", &[], "/notice <target> <text>"),
    cmd("query", &["q"], "/query [nick]"),
    cmd("join", &["j"], "/join <#channel>[,<#channel>] [key]"),
    cmd("part", &[], "/part [#channel] [reason]"),
    cmd("cycle", &[], "/cycle [#channel] [reason]"),
    cmd("topic", &[], "/topic [#channel] [text | -delete]"),
    cmd("nick", &[], "/nick <nick>"),
    cmd("away", &[], "/away [reason]"),
    cmd("ctcp", &[], "/ctcp <target> <VERB> [args]"),
    cmd("ping", &[], "/ping <target>"),
    cmd("op", &[], "/op <nick> [nick...]"),
    cmd("deop", &[], "/deop <nick> [nick...]"),
    cmd("voice", &[], "/voice <nick> [nick...]"),
    cmd("devoice", &[], "/devoice <nick> [nick...]"),
    cmd("kick", &[], "/kick <nick> [reason]"),
    cmd("kb", &["kickban"], "/kb <nick> [reason]"),
    cmd("ban", &[], "/ban <nick-or-mask>"),
    cmd("unban", &[], "/unban <mask>"),
    cmd("mode", &[], "/mode [target] <modes> [params]"),
    cmd("umode", &[], "/umode [modes]"),
    cmd("names", &["n"], "/names [#channel]"),
    cmd("quote", &["raw"], "/quote <raw IRC line>"),
    cmd("oper", &[], "/oper <name> <password>"),
    cmd("kill", &[], "/kill <nick> [reason]"),
    cmd("stats", &[], "/stats [query]"),
    cmd("rehash", &[], "/rehash"),
    cmd("connect", &[], "/connect <network>"),
    cmd("disconnect", &[], "/disconnect [network] [reason]"),
    cmd("reconnect", &[], "/reconnect [network] [reason]"),
    cmd("quit", &[], "/quit [reason]"),
    cmd("e2e", &[], "/e2e pair | join <link> | accept | decline | code <nn> | cancel | devices | revoke <id> | channel | reset | forget"),
    cmd("hilight", &["highlight"], "/hilight <pattern>"),
    cmd("dehilight", &[], "/dehilight <pattern>"),
    cmd("ignore", &[], "/ignore <nick!user@host> [text pattern]"),
    cmd("unignore", &[], "/unignore <nick!user@host> [text pattern]"),
    cmd("np", &[], "/np"),
    cmd("beep", &[], "/beep [sound]"),
    cmd("notify", &["watch"], "/notify <nick> [nick...]"),
    cmd("alias", &[], "/alias <name> <expansion>"),
    cmd("unalias", &[], "/unalias <name>"),
    cmd("ame", &[], "/ame <text>"),
    cmd("amsg", &[], "/amsg <text>"),
    cmd("cs", &[], "/cs [text]"),
    cmd("ns", &[], "/ns [text]"),
    cmd("ms", &[], "/ms [text]"),
    cmd("os", &[], "/os [text]"),
    cmd("hs", &[], "/hs [text]"),
    cmd("rs", &[], "/rs [text]"),
    local_cmd("links", "/links"),
    local_cmd("recover", "/recover"),
    local_cmd("mentions", "/mentions"),
    local_cmd("archive", "/archive"),
    local_cmd("list", "/list [search]"),
    local_cmd("who", "/who [#channel]"),
    local_cmd("info", "/info"),
    local_cmd("version", "/version"),
    CommandInfo {
        name: "whois",
        aliases: &["w"],
        syntax: "/whois <nick> [server]",
        local: true,
    },
    local_cmd("whowas", "/whowas <nick>"),
    local_cmd("banlist", "/banlist [#channel] [mode]"),
    local_cmd("motd", "/motd [server]"),
    local_cmd("admin", "/admin [server]"),
    local_cmd("invite", "/invite <nick> [#channel]"),
    local_cmd("lusers", "/lusers [mask [server]]"),
];

impl CommandInfo {
    fn has_name(&self, word: &str) -> bool {
        self.name == word || self.aliases.contains(&word)
    }
}

/// The command a word (without the slash, any case) names, by main name or
/// alias.
pub fn command_info(word: &str) -> Option<&'static CommandInfo> {
    let word = word.to_ascii_lowercase();
    COMMANDS.iter().find(|info| info.has_name(&word))
}

/// The commands whose main name or alias starts with `prefix` (without the
/// slash, any case), in table order.
pub fn matching_commands(prefix: &str) -> Vec<&'static CommandInfo> {
    let prefix = prefix.to_ascii_lowercase();
    COMMANDS
        .iter()
        .filter(|info| {
            info.name.starts_with(&prefix)
                || info.aliases.iter().any(|alias| alias.starts_with(&prefix))
        })
        .collect()
}

/// The main name of the command a line runs, or `None` when the line is not
/// a command Cordiale accepts: plain text, `//text`, an unknown command, or a
/// known one with missing or malformed arguments. Only the name leaves this
/// function; the arguments never do.
pub fn accepted_command_name(line: &str) -> Option<&'static str> {
    let rest = line.trim().strip_prefix('/')?;
    let (word, args) = split_word(rest);
    let info = command_info(word)?;
    if info.local {
        return Some(info.name);
    }
    // Parse under the main name, so the short forms `/n` and `/w` count.
    let canonical = format!("/{} {args}", info.name);
    match parse(&canonical) {
        Some(SlashCommand::Usage(_) | SlashCommand::Unknown(_)) | None => None,
        Some(_) => Some(info.name),
    }
}

/// How many aliases may expand into one another before the chain is
/// refused, as in Cicchetto.
pub const MAX_ALIAS_DEPTH: usize = 5;

/// Aliases every account has; an alias of the same name set by the user wins.
pub const BUILTIN_ALIASES: &[(&str, &str)] = &[("onotice", "notice @$C $*")];

/// Why [`expand_aliases`] refused a line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AliasError {
    /// The alias chain runs deeper than [`MAX_ALIAS_DEPTH`]; holds the chain.
    TooDeep(String),
    /// An alias uses `$C` in a window that has no target; holds the alias.
    NoTarget(String),
}

/// Expands the user's aliases (`name -> expansion`, names without the
/// slash) at the head of a slash command, the way Cicchetto does before
/// dispatching: `$1`..`$9` take one argument (missing ones are empty), `$N-`
/// the Nth argument and the rest joined by single spaces, `$*` the raw
/// argument text, and an expansion without argument placeholders gets the
/// arguments appended. `$C` is the `target` of the window where the line was
/// typed (channel or query peer) and is replaced anywhere, at every step of
/// the chain. `/alias` and `/unalias` are never expanded. The short forms
/// `/w` and `/n` become `/whois` and `/names`. Returns the line to parse, or
/// the reason it was refused.
pub fn expand_aliases(
    input: &str,
    aliases: &HashMap<String, String>,
    target: Option<&str>,
) -> Result<String, AliasError> {
    let line = input.trim();
    let Some(stripped) = line.strip_prefix('/') else {
        return Ok(input.to_string());
    };
    if stripped.starts_with('/') {
        return Ok(input.to_string());
    }
    let (first, first_rest) = split_word(stripped);
    let (mut verb, mut rest) = (first.to_string(), first_rest.to_string());
    let mut chain = vec![verb.to_ascii_lowercase()];
    let mut expanded_any = false;
    for depth in 0.. {
        let lower = verb.to_ascii_lowercase();
        if lower == "alias" || lower == "unalias" {
            break;
        }
        let Some(template) = alias_template(&lower, aliases) else {
            break;
        };
        if depth >= MAX_ALIAS_DEPTH {
            return Err(AliasError::TooDeep(chain.join(" → ")));
        }
        let expanded = substitute_alias(template.trim_start_matches('/'), &rest, target)
            .ok_or_else(|| AliasError::NoTarget(lower.clone()))?;
        let (next_verb, next_rest) = split_word(expanded.trim());
        verb = next_verb.to_string();
        rest = next_rest.to_string();
        chain.push(verb.to_ascii_lowercase());
        expanded_any = true;
    }
    let short_form = match verb.to_ascii_lowercase().as_str() {
        "w" => Some("whois"),
        "n" => Some("names"),
        _ => None,
    };
    if !expanded_any && short_form.is_none() {
        return Ok(input.to_string());
    }
    let verb = short_form.map(str::to_string).unwrap_or(verb);
    Ok(if rest.is_empty() {
        format!("/{verb}")
    } else {
        format!("/{verb} {rest}")
    })
}

/// The template of the alias `name` (without the slash, lower case): the
/// user's alias first, then the built-in one.
fn alias_template<'a>(name: &str, aliases: &'a HashMap<String, String>) -> Option<&'a str> {
    aliases
        .iter()
        .find_map(|(alias, expansion)| {
            alias
                .trim_start_matches('/')
                .eq_ignore_ascii_case(name)
                .then_some(expansion.as_str())
        })
        .or_else(|| {
            BUILTIN_ALIASES
                .iter()
                .find_map(|(alias, expansion)| (*alias == name).then_some(*expansion))
        })
}

/// One alias the compose line expands, for the command picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliasInfo {
    /// The name, without the slash, in lower case.
    pub name: String,
    /// The command the alias expands to, as written: the placeholders stay.
    /// An alias that leads to another alias shows each step, joined by ` → `.
    pub expansion: String,
}

/// The user and built-in aliases whose name starts with `prefix` (without
/// the slash, any case), in name order. It only reads the templates: nothing
/// is substituted or run.
pub fn matching_aliases(prefix: &str, aliases: &HashMap<String, String>) -> Vec<AliasInfo> {
    let prefix = prefix.to_ascii_lowercase();
    let names: BTreeSet<String> = aliases
        .keys()
        .map(String::as_str)
        .chain(BUILTIN_ALIASES.iter().map(|(name, _)| *name))
        .map(|name| name.trim_start_matches('/').to_ascii_lowercase())
        // `/alias` and `/unalias` are never expanded.
        .filter(|name| !matches!(name.as_str(), "" | "alias" | "unalias"))
        .filter(|name| !name.contains(char::is_whitespace) && name.starts_with(&prefix))
        .collect();
    names
        .into_iter()
        .filter_map(|name| {
            let expansion = alias_preview(&name, aliases)?;
            Some(AliasInfo { name, expansion })
        })
        .collect()
}

/// The steps the alias `name` goes through, or `None` when it is not an
/// alias. A loop, or a chain deeper than [`MAX_ALIAS_DEPTH`], ends in `…`.
fn alias_preview(name: &str, aliases: &HashMap<String, String>) -> Option<String> {
    let mut seen = vec![name.to_string()];
    let mut steps: Vec<String> = Vec::new();
    let mut template = alias_template(name, aliases);
    while let Some(current) = template {
        let current = current.trim().trim_start_matches('/');
        steps.push(format!("/{current}"));
        let verb = split_word(current).0.to_ascii_lowercase();
        if matches!(verb.as_str(), "alias" | "unalias") {
            break;
        }
        template = alias_template(&verb, aliases);
        if template.is_some() && (seen.contains(&verb) || steps.len() >= MAX_ALIAS_DEPTH) {
            steps.push("…".to_string());
            break;
        }
        seen.push(verb);
    }
    (!steps.is_empty()).then(|| steps.join(" → "))
}

/// Fills an alias template from the arguments typed after it and the window
/// `target`. Returns `None` when the template uses `$C` without a target.
fn substitute_alias(template: &str, rest: &str, target: Option<&str>) -> Option<String> {
    let args: Vec<&str> = rest.split_whitespace().collect();
    let bytes = template.as_bytes();
    let mut out = String::new();
    let mut substituted = false;
    let mut index = 0;
    while index < template.len() {
        if bytes[index] == b'$' {
            match bytes.get(index + 1).copied() {
                Some(b'*') => {
                    out.push_str(rest);
                    substituted = true;
                    index += 2;
                    continue;
                }
                Some(digit @ b'1'..=b'9') => {
                    let position = usize::from(digit - b'1');
                    if bytes.get(index + 2) == Some(&b'-') {
                        let tail = args.get(position..).unwrap_or_default();
                        out.push_str(&tail.join(" "));
                        index += 3;
                    } else {
                        out.push_str(args.get(position).copied().unwrap_or_default());
                        index += 2;
                    }
                    substituted = true;
                    continue;
                }
                Some(b'C') => {
                    out.push_str(target?);
                    index += 2;
                    continue;
                }
                _ => {}
            }
        }
        let character = template[index..].chars().next().unwrap_or_default();
        out.push(character);
        index += character.len_utf8();
    }
    Some(if substituted || rest.is_empty() {
        out
    } else {
        format!("{out} {rest}")
    })
}

#[cfg(test)]
mod tests {
    use super::SlashCommand::*;
    use super::*;

    #[test]
    fn plain_text_and_escapes() {
        assert_eq!(parse("hello"), None);
        assert_eq!(parse("/"), None);
        assert_eq!(parse("//etc/hosts"), Some(Say("/etc/hosts".to_string())));
        assert_eq!(parse("/frob x"), Some(Unknown("/frob".to_string())));
    }

    #[test]
    fn me_msg_notice_and_query() {
        assert_eq!(
            parse("/me waves  hi"),
            Some(Action("waves  hi".to_string()))
        );
        assert_eq!(
            parse("/MSG alice hi there"),
            Some(Msg {
                target: "alice".to_string(),
                text: "hi there".to_string()
            })
        );
        assert_eq!(
            parse("/msg +#rust hi"),
            Some(Msg {
                target: "+#rust".to_string(),
                text: "hi".to_string()
            })
        );
        assert_eq!(
            parse("/msg @+#rust hi"),
            Some(Msg {
                target: "@+#rust".to_string(),
                text: "hi".to_string()
            })
        );
        assert!(is_statusmsg_target("@#rust"));
        assert!(is_statusmsg_target("@+#rust"));
        assert!(!is_statusmsg_target("+rust"));
        assert!(matches!(parse("/msg #rust hi"), Some(Usage(_))));
        assert!(matches!(parse("/msg +rust hi"), Some(Usage(_))));
        assert!(matches!(parse("/msg alice"), Some(Usage(_))));
        assert_eq!(
            parse("/notice #rust heads up"),
            Some(Notice {
                target: "#rust".to_string(),
                text: "heads up".to_string()
            })
        );
        assert_eq!(parse("/q bob"), Some(Query(Some("bob".to_string()))));
        assert_eq!(parse("/query"), Some(Query(None)));
        assert_eq!(
            parse("/ns identify secret"),
            Some(Msg {
                target: "NickServ".to_string(),
                text: "identify secret".to_string()
            })
        );
        for (shortcut, service) in [
            ("/cs", "ChanServ"),
            ("/ns", "NickServ"),
            ("/ms", "MemoServ"),
            ("/os", "OperServ"),
            ("/hs", "HelpServ"),
            ("/rs", "RootServ"),
        ] {
            assert_eq!(
                parse(shortcut),
                Some(ServiceConsole(service.to_string())),
                "{shortcut} should open the {service} console"
            );
            assert_eq!(
                parse(&format!("{shortcut} help")),
                Some(Msg {
                    target: service.to_string(),
                    text: "help".to_string(),
                }),
                "{shortcut} with a command should keep the direct service shortcut"
            );
        }
        assert!(is_service_nick("ChanServ"));
        assert!(!is_service_nick("serv"));
    }

    #[test]
    fn join_accepts_single_character_channels_the_network_allows() {
        let both = ["#".to_string(), "&".to_string()];
        for chantypes in [&both[..], &[]] {
            for (line, expected) in [
                ("/join #", "#"),
                ("/join &", "&"),
                ("/join #,&", "#,&"),
                ("/join #a,#", "#a,#"),
            ] {
                assert_eq!(
                    parse_for_network(line, chantypes),
                    Some(Join {
                        channels: expected.to_string(),
                        key: None
                    }),
                    "{line}"
                );
            }
        }
    }

    #[test]
    fn join_rejects_incomplete_targets() {
        let all = ["#", "&", "!", "+"].map(str::to_string);
        for line in ["/join !", "/join +", "/join #a,+", "/join #,"] {
            assert!(matches!(parse(line), Some(Usage(_))), "{line}");
            assert!(
                matches!(parse_for_network(line, &all), Some(Usage(_))),
                "{line}"
            );
        }
        let hash_only = ["#".to_string()];
        for line in ["/join &", "/join #a,&"] {
            assert!(
                matches!(parse_for_network(line, &hash_only), Some(Usage(_))),
                "{line}"
            );
        }
    }

    #[test]
    fn a_bare_prefix_is_complete_only_when_the_network_allows_it() {
        let hash_only = ["#".to_string()];
        let joined_value = ["#&".to_string()];
        for name in ["#", "&"] {
            assert!(!is_incomplete_channel(name, &[]), "{name}");
            assert!(!is_incomplete_channel(name, &joined_value), "{name}");
        }
        assert!(!is_incomplete_channel("#", &hash_only));
        assert!(is_incomplete_channel("&", &hash_only));
        for name in ["!", "+"] {
            assert!(is_incomplete_channel(name, &[]), "{name}");
            assert!(is_incomplete_channel(name, &[name.to_string()]), "{name}");
        }
        for name in ["#a", "&a", "##", "nick", ""] {
            assert!(!is_incomplete_channel(name, &hash_only), "{name}");
        }
    }

    #[test]
    fn join_part_cycle_and_topic() {
        assert_eq!(
            parse("/join rust"),
            Some(Join {
                channels: "#rust".to_string(),
                key: None
            })
        );
        assert_eq!(
            parse("/j #a,#b key"),
            Some(Join {
                channels: "#a,#b".to_string(),
                key: Some("key".to_string())
            })
        );
        assert!(matches!(parse("/join a,b"), Some(Usage(_))));
        assert!(matches!(parse("/join"), Some(Usage(_))));
        assert_eq!(
            parse("/part"),
            Some(Part {
                channel: None,
                reason: None
            })
        );
        assert_eq!(
            parse("/part #rust bye all"),
            Some(Part {
                channel: Some("#rust".to_string()),
                reason: Some("bye all".to_string())
            })
        );
        assert_eq!(
            parse("/cycle see you"),
            Some(Cycle {
                channel: None,
                reason: Some("see you".to_string())
            })
        );
        assert_eq!(
            parse("/topic new topic"),
            Some(TopicSet {
                channel: None,
                text: "new topic".to_string()
            })
        );
        assert_eq!(
            parse("/topic #rust -delete"),
            Some(TopicClear {
                channel: Some("#rust".to_string())
            })
        );
        assert_eq!(
            parse("/topic # #rust rocks"),
            Some(TopicSet {
                channel: None,
                text: "#rust rocks".to_string()
            })
        );
        assert_eq!(parse("/topic"), Some(TopicShow { channel: None }));
        assert_eq!(
            parse("/topic #rust"),
            Some(TopicShow {
                channel: Some("#rust".to_string())
            })
        );
    }

    #[test]
    fn session_verbs() {
        assert_eq!(parse("/nick neo"), Some(Nick("neo".to_string())));
        assert!(matches!(parse("/nick a b"), Some(Usage(_))));
        assert_eq!(parse("/away"), Some(Away(None)));
        assert_eq!(parse("/away :"), Some(Away(None)));
        assert_eq!(parse("/away :lunch"), Some(Away(Some("lunch".to_string()))));
        assert_eq!(
            parse("/disconnect libera going home"),
            Some(Disconnect {
                network: Some("libera".to_string()),
                reason: Some("going home".to_string())
            })
        );
        assert_eq!(
            parse("/reconnect"),
            Some(Reconnect {
                network: None,
                reason: None
            })
        );
        assert_eq!(
            parse("/connect libera"),
            Some(Connect("libera".to_string()))
        );
        assert_eq!(parse("/quit bye"), Some(Quit(Some("bye".to_string()))));
    }

    #[test]
    fn ctcp_and_ping() {
        assert_eq!(
            parse("/ctcp bob version"),
            Some(Ctcp {
                target: "bob".to_string(),
                verb: "VERSION".to_string(),
                args: None
            })
        );
        assert_eq!(parse("/ping bob"), Some(Ping("bob".to_string())));
        assert!(matches!(parse("/ctcp bob"), Some(Usage(_))));
    }

    #[test]
    fn operator_verbs() {
        assert_eq!(
            parse("/voice a b"),
            Some(NickModes {
                verb: "voice",
                nicks: vec!["a".to_string(), "b".to_string()]
            })
        );
        assert!(matches!(parse("/op"), Some(Usage(_))));
        assert_eq!(
            parse("/kick troll go away"),
            Some(Kick {
                nick: "troll".to_string(),
                reason: "go away".to_string()
            })
        );
        assert_eq!(
            parse("/kickban troll bye"),
            Some(KickBan {
                nick: "troll".to_string(),
                reason: "bye".to_string()
            })
        );
        assert!(matches!(parse("/kb"), Some(Usage(_))));
        assert_eq!(parse("/ban *!*@spam"), Some(Ban("*!*@spam".to_string())));
        assert_eq!(
            parse("/unban *!*@spam"),
            Some(Unban("*!*@spam".to_string()))
        );
        assert_eq!(
            parse("/mode +o alice"),
            Some(Mode {
                target: None,
                modes: "+o".to_string(),
                params: vec!["alice".to_string()]
            })
        );
        assert_eq!(
            parse("/mode #rust +k secret"),
            Some(Mode {
                target: Some("#rust".to_string()),
                modes: "+k".to_string(),
                params: vec!["secret".to_string()]
            })
        );
        assert_eq!(
            parse("/mode #rust"),
            Some(ModeShow {
                channel: Some("#rust".to_string())
            })
        );
        assert_eq!(parse("/mode"), Some(ModeShow { channel: None }));
        assert!(matches!(parse("/mode alice"), Some(Usage(_))));
        assert_eq!(parse("/umode +i"), Some(Umode("+i".to_string())));
        assert_eq!(parse("/umode"), Some(UmodeShow));
        assert_eq!(parse("/names"), Some(Names(None)));
        assert_eq!(
            parse("/quote PRIVMSG x :y"),
            Some(Raw("PRIVMSG x :y".to_string()))
        );
        assert_eq!(
            parse("/kill bot spam"),
            Some(Raw("KILL bot :spam".to_string()))
        );
        assert_eq!(parse("/stats u"), Some(Raw("STATS u".to_string())));
        assert_eq!(parse("/rehash"), Some(Raw("REHASH".to_string())));
        assert_eq!(
            parse("/oper admin hunter2"),
            Some(Oper {
                name: "admin".to_string(),
                password: "hunter2".to_string()
            })
        );
        assert!(matches!(parse("/oper admin"), Some(Usage(_))));
    }

    #[test]
    fn aliases_expand_like_cicchetto() {
        let aliases: HashMap<String, String> = [
            ("k", "kick $1 $2-"),
            ("wii", "/whois $1 $1"),
            ("hi", "msg $1 hello   there"),
            ("say", "me says $*"),
            ("j2", "join"),
            ("loop", "loop"),
        ]
        .into_iter()
        .map(|(name, expansion)| (name.to_string(), expansion.to_string()))
        .collect();
        let expand = |line: &str| expand_aliases(line, &aliases, None);
        assert_eq!(expand("hello"), Ok("hello".to_string()));
        assert_eq!(expand("//k x"), Ok("//k x".to_string()));
        assert_eq!(expand("/me waves"), Ok("/me waves".to_string()));
        assert_eq!(
            expand("/k troll go  away"),
            Ok("/kick troll go away".to_string())
        );
        assert_eq!(expand("/WII bob"), Ok("/whois bob bob".to_string()));
        assert_eq!(expand("/k"), Ok("/kick".to_string()));
        assert_eq!(expand("/say a  b"), Ok("/me says a  b".to_string()));
        assert_eq!(expand("/j2 #rust"), Ok("/join #rust".to_string()));
        assert_eq!(expand("/w alice"), Ok("/whois alice".to_string()));
        assert_eq!(expand("/n"), Ok("/names".to_string()));
        assert_eq!(expand("/alias k whois"), Ok("/alias k whois".to_string()));
        assert!(matches!(expand("/loop"), Err(AliasError::TooDeep(_))));
    }

    #[test]
    fn current_target_placeholder() {
        let aliases: HashMap<String, String> = [
            ("here", "topic $C"),
            ("tell", "msg $C $*"),
            ("at", "notice @$C"),
            ("word", "say x$Cy"),
            ("outer", "tell $1-"),
            ("deep", "here"),
        ]
        .into_iter()
        .map(|(name, expansion)| (name.to_string(), expansion.to_string()))
        .collect();
        let expand = |line: &str, target| expand_aliases(line, &aliases, target);
        assert_eq!(
            expand("/here", Some("#rust")),
            Ok("/topic #rust".to_string())
        );
        assert_eq!(expand("/here", Some("bob")), Ok("/topic bob".to_string()));
        assert_eq!(
            expand("/at hi", Some("#rust")),
            Ok("/notice @#rust hi".to_string())
        );
        assert_eq!(
            expand("/word", Some("#rust")),
            Ok("/say x#rusty".to_string())
        );
        assert_eq!(
            expand("/outer a b", Some("bob")),
            Ok("/msg bob a b".to_string())
        );
        assert_eq!(
            expand("/deep", Some("#rust")),
            Ok("/topic #rust".to_string())
        );
        assert_eq!(
            expand("/deep", None),
            Err(AliasError::NoTarget("here".to_string()))
        );
        assert_eq!(
            expand("/outer a", None),
            Err(AliasError::NoTarget("tell".to_string()))
        );
        // Aliases without `$C` still work in a window with no target.
        assert_eq!(expand("/w bob", None), Ok("/whois bob".to_string()));
    }

    #[test]
    fn builtin_onotice_alias() {
        let none = HashMap::new();
        assert_eq!(
            expand_aliases("/onotice hello all", &none, Some("#rust")),
            Ok("/notice @#rust hello all".to_string())
        );
        assert_eq!(
            expand_aliases("/ONOTICE", &none, Some("#rust")),
            Ok("/notice @#rust".to_string())
        );
        assert_eq!(
            expand_aliases("/onotice hi", &none, None),
            Err(AliasError::NoTarget("onotice".to_string()))
        );
        let own: HashMap<String, String> = [("onotice".to_string(), "me $*".to_string())].into();
        assert_eq!(
            expand_aliases("/onotice hi", &own, Some("#rust")),
            Ok("/me hi".to_string())
        );
    }

    #[test]
    fn alias_and_fan_out_verbs() {
        assert_eq!(
            parse("/alias /K kick $1"),
            Some(AliasDefine {
                name: "k".to_string(),
                expansion: "kick $1".to_string()
            })
        );
        assert!(matches!(parse("/alias k"), Some(Usage(_))));
        assert_eq!(parse("/unalias K"), Some(Unalias("k".to_string())));
        assert_eq!(
            parse("/ame waves"),
            Some(FanOut {
                action: true,
                text: "waves".to_string()
            })
        );
        assert!(matches!(parse("/amsg"), Some(Usage(_))));
        assert_eq!(
            parse("/hs help"),
            Some(Msg {
                target: "HelpServ".to_string(),
                text: "help".to_string()
            })
        );
    }

    #[test]
    fn beep_shows_or_sets_the_sound() {
        assert_eq!(parse("/beep"), Some(Beep(None)));
        assert_eq!(parse("/beep Chime"), Some(Beep(Some("chime".to_string()))));
        assert!(matches!(parse("/beep a b"), Some(Usage(_))));
    }

    #[test]
    fn e2e_pairing_steps() {
        assert_eq!(parse("/e2e pair"), Some(E2ePair(E2ePairAction::Start)));
        assert_eq!(parse("/e2e cancel"), Some(E2ePair(E2ePairAction::Cancel)));
        assert_eq!(parse("/e2e accept"), Some(E2ePair(E2ePairAction::Accept)));
        assert_eq!(parse("/e2e decline"), Some(E2ePair(E2ePairAction::Decline)));
        assert_eq!(
            parse("/e2e join abc.def"),
            Some(E2ePair(E2ePairAction::Join("abc.def".to_string())))
        );
        assert_eq!(
            parse("/e2e code 42"),
            Some(E2ePair(E2ePairAction::Code("42".to_string())))
        );
        for bad in [
            "/e2e",
            "/e2e join",
            "/e2e pair now",
            "/e2e accept now",
            "/e2e other",
        ] {
            assert!(matches!(parse(bad), Some(Usage(_))), "{bad}");
        }
        let shown = format!("{:?}", E2ePairAction::Join("secret-link".to_string()));
        assert!(!shown.contains("secret"));
    }

    #[test]
    fn e2e_management_steps() {
        assert_eq!(
            parse("/e2e devices"),
            Some(E2eManage(E2eManageAction::Devices))
        );
        assert_eq!(
            parse("/e2e revoke abcdefghijk"),
            Some(E2eManage(E2eManageAction::Revoke(
                "abcdefghijk".to_string()
            )))
        );
        assert_eq!(parse("/e2e reset"), Some(E2eManage(E2eManageAction::Reset)));
        assert_eq!(
            parse("/e2e reset yes"),
            Some(E2eManage(E2eManageAction::ResetConfirm))
        );
        assert_eq!(
            parse("/e2e forget"),
            Some(E2eManage(E2eManageAction::Forget))
        );
        assert_eq!(
            parse("/e2e forget yes"),
            Some(E2eManage(E2eManageAction::ForgetConfirm))
        );
        assert_eq!(
            parse("/e2e channel"),
            Some(E2eManage(E2eManageAction::Channel))
        );
        for bad in [
            "/e2e revoke",
            "/e2e reset now",
            "/e2e devices all",
            "/e2e forget now",
            "/e2e channel on",
        ] {
            assert!(matches!(parse(bad), Some(Usage(_))), "{bad}");
        }
    }

    #[test]
    fn list_verbs() {
        assert_eq!(
            parse("/hilight rust*"),
            Some(Highlight {
                add: true,
                pattern: "rust*".to_string()
            })
        );
        assert_eq!(
            parse("/dehilight rust*"),
            Some(Highlight {
                add: false,
                pattern: "rust*".to_string()
            })
        );
        assert_eq!(
            parse("/unignore *!*@spam"),
            Some(Ignore {
                add: false,
                mask: "*!*@spam".to_string(),
                text_pattern: None
            })
        );
        assert_eq!(
            parse("/ignore relay!*@*   <Some Nick>  says *"),
            Some(Ignore {
                add: true,
                mask: "relay!*@*".to_string(),
                text_pattern: Some("<Some Nick>  says *".to_string())
            })
        );
        // An ACTION is matched by Grappa on its unwrapped text, so the
        // pattern is written as the action's words.
        assert_eq!(
            parse("/unignore bot!*@* waves at *"),
            Some(Ignore {
                add: false,
                mask: "bot!*@*".to_string(),
                text_pattern: Some("waves at *".to_string())
            })
        );
        assert_eq!(
            parse("/ignore relay!*@*   "),
            Some(Ignore {
                add: true,
                mask: "relay!*@*".to_string(),
                text_pattern: None
            })
        );
        assert!(matches!(parse("/ignore"), Some(Usage(_))));
        assert_eq!(
            parse("/watch a b"),
            Some(Notify(vec!["a".to_string(), "b".to_string()]))
        );
        assert!(matches!(parse("/notify"), Some(Usage(_))));
    }

    #[test]
    fn command_table_matches_the_parser() {
        for info in COMMANDS {
            assert!(
                info.syntax.starts_with(&format!("/{}", info.name)),
                "{}",
                info.name
            );
            if info.local {
                assert!(matches!(
                    parse(&format!("/{}", info.name)),
                    Some(Unknown(_))
                ));
                continue;
            }
            for word in std::iter::once(&info.name).chain(info.aliases) {
                let canonical = accepted_command_name(&format!("/{word}"));
                let parsed = parse(&format!("/{word}"));
                assert!(
                    !matches!(parsed, Some(Unknown(_))) || *word == "n",
                    "{word}"
                );
                assert!(canonical.is_none() || canonical == Some(info.name));
            }
        }
    }

    #[test]
    fn command_names_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for info in COMMANDS {
            for word in std::iter::once(&info.name).chain(info.aliases) {
                assert!(seen.insert(*word), "{word}");
            }
        }
    }

    #[test]
    fn matching_aliases_show_the_unexpanded_command() {
        let aliases: HashMap<String, String> = [
            ("/Hi", "/msg $1 hello $2-"),
            ("greet", "hi bob"),
            ("alias", "quit"),
        ]
        .into_iter()
        .map(|(name, expansion)| (name.to_string(), expansion.to_string()))
        .collect();
        let found = |prefix: &str| -> Vec<(String, String)> {
            matching_aliases(prefix, &aliases)
                .into_iter()
                .map(|alias| (alias.name, alias.expansion))
                .collect()
        };
        let pair = |name: &str, expansion: &str| (name.to_string(), expansion.to_string());
        assert_eq!(
            found(""),
            vec![
                pair("greet", "/hi bob → /msg $1 hello $2-"),
                pair("hi", "/msg $1 hello $2-"),
                pair("onotice", "/notice @$C $*"),
            ]
        );
        assert_eq!(found("HI"), vec![pair("hi", "/msg $1 hello $2-")]);
        assert!(found("frob").is_empty());
    }

    #[test]
    fn matching_aliases_prefer_the_user_and_stop_a_loop() {
        let aliases: HashMap<String, String> = [("onotice", "say $*"), ("join", "join $1 key")]
            .into_iter()
            .map(|(name, expansion)| (name.to_string(), expansion.to_string()))
            .collect();
        let found = matching_aliases("", &aliases);
        assert_eq!(found[0].expansion, "/join $1 key → …");
        assert_eq!(found[1].expansion, "/say $*");
    }

    #[test]
    fn matching_commands_filters_by_prefix() {
        let names = |prefix: &str| -> Vec<&str> {
            matching_commands(prefix).iter().map(|c| c.name).collect()
        };
        assert_eq!(names("").len(), COMMANDS.len());
        assert_eq!(names("ki"), vec!["kick", "kb", "kill"]);
        assert_eq!(names("JOI"), vec!["join"]);
        assert!(names("frob").is_empty());
    }

    #[test]
    fn accepted_command_name_ignores_arguments_and_bad_lines() {
        assert_eq!(accepted_command_name("/join #rust"), Some("join"));
        assert_eq!(accepted_command_name("/J #rust"), Some("join"));
        assert_eq!(accepted_command_name("/n #rust"), Some("names"));
        assert_eq!(accepted_command_name("/w bob"), Some("whois"));
        assert_eq!(accepted_command_name("/links"), Some("links"));
        assert_eq!(accepted_command_name("/join"), None);
        assert_eq!(accepted_command_name("/frob x"), None);
        assert_eq!(accepted_command_name("//join #rust"), None);
        assert_eq!(accepted_command_name("hello"), None);
    }
}
