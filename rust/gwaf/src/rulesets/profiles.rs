// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Exceptions particular applications need.
//!
//! A WordPress comment that quotes `<?php echo $name; ?>` is PHP, and harmless
//! because of where it goes: into a field that is stored and shown. That is
//! something the application knows and a request does not say, so each exception
//! here names one rule, one path and one field, and says why.
//!
//! ```
//! let mut waf = gwaf::Waf::builder();
//! for exception in gwaf::rulesets::profiles::wordpress() {
//!     waf = waf.exception(exception);
//! }
//! let waf = waf.build()?;
//! # Ok::<(), gwaf::BuildError>(())
//! ```
//!
//! They cover what the applications do as installed. Plugins and themes can need
//! more, which running with [`Mode::DetectionOnly`](crate::Mode::DetectionOnly) for a
//! while shows.

use crate::exception::Exception;
use crate::types::{RuleId, TargetKind};

/// An exception for an argument: rule, path, name and reason.
fn argument((rule, path, key, note): (u32, &str, &str, &str)) -> Exception {
    Exception {
        rule: Some(RuleId(rule)),
        path: Some(path.into()),
        target: Some(TargetKind::Args),
        key: Some(key.into()),
        note: note.into(),
    }
}

/// What WordPress needs for its editors, comments and options.
#[must_use]
pub fn wordpress() -> Vec<Exception> {
    [
(4019, "/wp-comments-post.php", "comment", "comment bodies are stored and displayed, never executed; a WordPress site discussing PHP carries PHP in this field all day"),
(4010, "/wp-comments-post.php", "comment", "as above: a comment quoting a shell command is a comment"),
(4019, "/wp-json/wp/v2/*", "content", "post content is stored and rendered as markup, never executed"),
(4010, "/wp-json/wp/v2/*", "content", "post content: a code block in an article is not an injection point"),
(3010, "/wp-json/wp/v2/*", "content", "the block editor sends raw HTML by design; sanitisation is WordPress's job on render, and doing it here would break every post save"),
(2010, "/wp-json/wp/v2/*", "content", "post content is rendered, never queried; the head-to-head harness found this the moment it ran -- a post titled \"Understanding SQL injection\" quoting 1' OR '1'='1 in a code block is the single most on-brand false positive a WordPress WAF can have"),
(5010, "/wp-json/wp/v2/*", "content", "as above, for the Medium confidence tier"),
(2010, "/wp-admin/post.php", "content", "classic editor form post of the same content"),
(3010, "/wp-admin/post.php", "content", "classic editor form post of the same content"),
(4007, "/wp-admin/admin-ajax.php", "value", "the options API stores serialized PHP; rule 4007 requires a class name so this only matters for the array forms plugins save"),
(1013, "/wp-comments-post.php", "url", "the comment form's url field is the commenter's own website, displayed as a link and never followed by the server"),
].map(argument).into()
}

/// What Drupal needs to have articles edited.
#[must_use]
pub fn drupal() -> Vec<Exception> {
    [
        (
            3010,
            "/node/*",
            "body[0][value]",
            "node bodies carry raw markup; Drupal filters on render by text format",
        ),
        (
            4010,
            "/node/*",
            "body[0][value]",
            "a code block in an article body is not an injection point",
        ),
        (
            4019,
            "/node/*",
            "body[0][value]",
            "documentation nodes quote PHP; Drupal has not evaluated body PHP since 8.0",
        ),
        (
            3010,
            "/jsonapi/*",
            "body",
            "the same content through JSON:API",
        ),
    ]
    .map(argument)
    .into()
}

/// What the usual report packages of Laravel need. Limit the path to the routes
/// that have one.
#[must_use]
pub fn laravel() -> Vec<Exception> {
    [
(2010, "/api/*/reports", "query", "report builders accept a filter fragment by design; scope this to the routes that actually have one rather than leaving it site-wide"),
(5010, "/api/*/reports", "query", "as above, for the lower-confidence tier"),
].map(argument).into()
}

/// What an application needs that is there to store attacks: an issue tracker, a
/// paste service, a security wiki. The paths are those of Jira, as an example.
#[must_use]
pub fn issue_tracker() -> Vec<Exception> {
    // The second four are the same detections at medium confidence.
    [3010, 2010, 4010, 4019, 5011, 5010, 5012, 5013]
        .into_iter()
        .flat_map(|rule| ["description", "body"].map(|key| (rule, "/rest/api/*", key, STORED)))
        .map(argument)
        .collect()
}

const STORED: &str = "this application stores attack payloads as content by design; the field is displayed, never executed or queried";
