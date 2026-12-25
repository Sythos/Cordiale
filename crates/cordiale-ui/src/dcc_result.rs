// MIT License
//
// Copyright (c) 2026 Sythos (https://www.sythos.net/)
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

//! The structured result of a failed DCC transfer (`meta.event`, Grappa
//! protocol v70). The window writes the sentence in the interface language;
//! the row keeps the server body for every event this module does not know.

use serde_json::Value;
use slint::Model as _;

use crate::{AppWindow, ChatLine, DccResult};

/// A value of the event as the text the sentence shows. Control characters
/// would break the one line of the row.
pub(crate) fn text(event: &Value, key: &str) -> Option<slint::SharedString> {
    let value = event.get(key)?.as_str()?;
    Some(value.replace(char::is_control, " ").into())
}

fn number(event: &Value, key: &str) -> Option<slint::SharedString> {
    match event.get(key)? {
        Value::Number(number) => Some(number.to_string().into()),
        _ => None,
    }
}

/// Reads `meta.event` of a row. `None` for a row without an event, for an
/// unknown code and for a shape that misses a value of its code.
pub(crate) fn parse(payload: &Value) -> Option<DccResult> {
    let event = payload.get("meta")?.get("event")?;
    let code = event.get("code")?.as_str()?;
    let mut result = DccResult {
        code: code.into(),
        nick: text(event, "nick")?,
        // `null` when the server can show nothing of the name.
        file: text(event, "file").unwrap_or_default(),
        ..Default::default()
    };
    match code {
        "dcc_expired"
        | "dcc_connect_refused"
        | "dcc_connect_timeout"
        | "dcc_idle_timeout"
        | "dcc_passive"
        | "dcc_malformed"
        | "dcc_address"
        | "dcc_spool"
        | "dcc_too_many" => {}
        "dcc_short_transfer" => {
            result.received = number(event, "received")?;
            result.declared = number(event, "declared")?;
        }
        "dcc_too_slow" => {
            result.received = number(event, "received")?;
            result.declared = number(event, "declared")?;
            result.seconds = number(event, "seconds")?;
        }
        "dcc_tcp" | "dcc_fs" => result.reason = text(event, "reason")?,
        "dcc_subcommand" => result.verb = text(event, "verb")?,
        "dcc_too_large" => result.limit = number(event, "mb")?,
        "dcc_daily" => result.count = number(event, "n")?,
        _ => return None,
    }
    Some(result)
}

/// Puts the translated sentence in place of the server body of a DCC result
/// row. Every other row stays as it is. The sentence is plain text, so a
/// file name never becomes markup or a link.
pub(crate) fn localize(ui: &AppWindow, line: &mut ChatLine) {
    if line.dcc_result.code.is_empty() {
        return;
    }
    let sentence = ui.invoke_dcc_result_text(line.dcc_result.clone());
    if sentence.is_empty() {
        return;
    }
    line.body = slint::StyledText::from_plain_text(&sentence);
    line.selectable = true;
    line.selectable_body = sentence.clone();
    line.overlay_body = Default::default();
    line.dcc_result.text = sentence;
}

/// Translates the shown DCC result rows again, after a language change.
pub(crate) fn relocalize(ui: &AppWindow) {
    let lines = ui.get_chat_lines();
    for index in 0..lines.row_count() {
        let Some(mut line) = lines.row_data(index) else {
            continue;
        };
        if !line.dcc_result.code.is_empty() {
            localize(ui, &mut line);
            lines.set_row_data(index, line);
        }
    }
}
