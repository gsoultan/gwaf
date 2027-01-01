// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

use crate::types::{Span, TargetKind};

/// One recorded value. Its bytes are in the transaction's buffer, which may move
/// as it grows, so they are kept as offsets.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Value {
    pub(crate) kind: TargetKind,
    pub(crate) key: Span,
    pub(crate) data: Span,
    /// Passed a schema whose type cannot spell an attack, so no rule can match.
    pub(crate) inert: bool,
}

/// A value and its bytes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct View<'a> {
    pub(crate) kind: TargetKind,
    pub(crate) key: &'a [u8],
    /// Where the key is in the transaction's buffer.
    pub(crate) key_span: Span,
    pub(crate) data: &'a [u8],
    pub(crate) inert: bool,
}

/// The values a phase evaluates.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Values<'a> {
    pub(crate) items: &'a [Value],
    pub(crate) buf: &'a [u8],
}

impl<'a> Values<'a> {
    pub(crate) fn iter(self) -> impl Iterator<Item = View<'a>> + 'a {
        self.items.iter().map(move |v| View {
            kind: v.kind,
            key: v.key.of(self.buf),
            key_span: v.key,
            data: v.data.of(self.buf),
            inert: v.inert,
        })
    }

    pub(crate) fn first(self, kind: TargetKind) -> Option<&'a [u8]> {
        self.items
            .iter()
            .find(|v| v.kind == kind)
            .map(|v| v.data.of(self.buf))
    }
}
