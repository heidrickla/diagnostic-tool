use super::{
    content::{Content, Scrubbed},
    Carry,
};
use crate::envelope::{encode_app, Body, Envelope, Frame, WireError, WIRE_VERSION};
use crate::messages::AppToRelay;
use serde_json::Value;

/// One typed content reading owns filtering across fields and frames of a support session.
#[derive(Default)]
pub struct OutboundFilter {
    carry: Carry,
}

impl OutboundFilter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn encode(&mut self, body: &AppToRelay) -> Result<Frame, WireError> {
        let kind = body.kind();
        let mut content = Content::capture(&Envelope {
            v: WIRE_VERSION,
            ch: body.channel(),
            body,
        })
        .map_err(|_| WireError::ENCODE)?;
        // A frame that is not sent does not move the session's reading on.
        let mut carry = self.carry.clone();
        content.filter(&mut carry);
        let value = Scrubbed(content.value());
        let frame = encode_app(&FilteredAppText {
            kind,
            value: &value.0,
        })?;
        self.carry = carry;
        Ok(frame)
    }
}

/// Only the outbound filter can construct this input to the app encoder.
pub(crate) struct FilteredAppText<'a> {
    kind: &'static str,
    value: &'a Value,
}

impl FilteredAppText<'_> {
    pub(crate) fn kind(&self) -> &'static str {
        self.kind
    }

    pub(crate) fn value(&self) -> &Value {
        self.value
    }

    pub(crate) fn console_data(&self) -> Option<&str> {
        self.value["body"]["data"].as_str()
    }
}
