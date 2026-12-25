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

//! The structured cause of a failed connection on a `$server` row
//! (`meta.link_failure`, Grappa protocol v70). The row shows it the same way
//! as a DCC result: a translated sentence in place of the server body.

use serde_json::Value;

use crate::{dcc_result, DccResult};

/// The codes of `link_failure`. `home-reason-message` in the interface has a
/// message for each one.
pub(crate) const CODES: [&str; 7] = [
    "link_refused",
    "link_timeout",
    "link_host_unreachable",
    "link_network_unreachable",
    "link_reset",
    "link_dns",
    "link_closed",
];

/// Reads `meta.link_failure` of a row. `None` for a row without it, for an
/// unknown code and for a shape without a `code` and a `reason` string.
pub(crate) fn parse(payload: &Value) -> Option<DccResult> {
    let failure = payload.get("meta")?.get("link_failure")?;
    let code = failure.get("code")?.as_str()?;
    if !CODES.contains(&code) {
        return None;
    }
    Some(DccResult {
        code: code.into(),
        reason: dcc_result::text(failure, "reason")?,
        ..Default::default()
    })
}
