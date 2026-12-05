//! Masking of registered secret values in a shell or exec channel (see
//! `warpgate_core::secret_masking`).
//!
//! The target's output (stdout, and each extended stream such as stderr on
//! its own) is masked on its way to the client and in the recording. The
//! client's input is sent to the target as it is; only its recorded copy is
//! masked. Each stream holds back a tail that may still become a value, and
//! releases it at the end of the stream.

use std::collections::BTreeMap;

use warpgate_core::secret_masking::StreamMask;

#[derive(Default)]
pub struct ChannelMask {
    output: StreamMask,
    error_output: BTreeMap<u32, StreamMask>,
    input: StreamMask,
    /// Whether the client gets the masked output, decided at the first
    /// output. The recording always gets it masked.
    pub client_masked: Option<bool>,
}

/// Which stream of a channel's output
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputStream {
    Standard,
    Extended(u32),
}

impl ChannelMask {
    pub fn output(&mut self, stream: OutputStream, data: &[u8]) -> Vec<u8> {
        match stream {
            OutputStream::Standard => self.output.push(data),
            OutputStream::Extended(ext) => self.error_output.entry(ext).or_default().push(data),
        }
    }

    pub fn input(&mut self, data: &[u8]) -> Vec<u8> {
        self.input.push(data)
    }

    /// The end of the output: what each stream still holds
    pub fn finish_output(&mut self) -> Vec<(OutputStream, Vec<u8>)> {
        let mut tails = vec![(OutputStream::Standard, self.output.finish())];
        for (ext, mask) in &mut self.error_output {
            tails.push((OutputStream::Extended(*ext), mask.finish()));
        }
        tails.retain(|(_, tail)| !tail.is_empty());
        tails
    }

    /// The end of the input: what it still holds
    pub fn finish_input(&mut self) -> Vec<u8> {
        self.input.finish()
    }
}
