// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

//! Secrets, error pages and signs of a break-in that leave in a response, and
//! secrets that arrive in a request.
//!
//! They read response bodies, so the embedder has to give those to the
//! transaction. What a rule reports can itself be a secret: take care where
//! [`Finding::matched`](gwaf::Finding::matched) is written.

mod card;

pub use card::{CardNumber, card_number};

use gwaf::{
    Action,
    Confidence::{self, Certain, High, Medium},
    Phase, Rule,
    Severity::{self, Critical, Error, Warning},
    TargetKind,
};

use crate::PatternError;
use crate::Test::{self, CardNumber as Card, Contains, ContainsAny, Matches};

/// A rule about responses: ID, severity, confidence, message, test and tags.
type Leak = (
    u32,
    Severity,
    Confidence,
    &'static str,
    Test,
    &'static [&'static str],
);

/// Keys, tokens, card numbers and passwords in a response.
pub fn credentials() -> Result<Vec<Rule>, PatternError> {
    outbound(CREDENTIALS)
}

/// Error messages in a response that show how the application is built.
pub fn disclosure() -> Result<Vec<Rule>, PatternError> {
    outbound(DISCLOSURE)
}

/// Responses that show an attack has worked: `/etc/passwd`, the output of `id`,
/// a cloud machine's credentials.
pub fn compromise() -> Result<Vec<Rule>, PatternError> {
    outbound(COMPROMISE)
}

/// Keys and tokens in a request. These only log, because people do send their own
/// keys to applications that ask for them.
pub fn inbound() -> Result<Vec<Rule>, PatternError> {
    INBOUND
        .iter()
        .map(|&(id, msg, test)| {
            Ok(Rule {
                targets: vec![TargetKind::Args.into(), TargetKind::RequestBody.into()],
                actions: vec![Action::Log],
                ..rule(
                    Phase::RequestBody,
                    (id, Warning, Certain, msg, test, &["leak", "inbound"]),
                )?
            })
        })
        .collect()
}

/// All of the above.
pub fn rules() -> Result<Vec<Rule>, PatternError> {
    Ok([credentials()?, disclosure()?, compromise()?, inbound()?].concat())
}

fn outbound(leaks: &[Leak]) -> Result<Vec<Rule>, PatternError> {
    leaks
        .iter()
        .map(|&leak| rule(Phase::ResponseBody, leak))
        .collect()
}

fn rule(
    phase: Phase,
    (id, severity, confidence, msg, test, tags): Leak,
) -> Result<Rule, PatternError> {
    Ok(Rule {
        id: gwaf::RuleId(id),
        derived_from: None,
        phase,
        targets: vec![TargetKind::ResponseBody.into()],
        transforms: Vec::new(),
        op: test.operator()?,
        actions: vec![Action::Block],
        severity,
        confidence,
        msg: msg.into(),
        tags: tags.iter().map(|&t| t.into()).collect(),
    })
}

const PRIVATE_KEY: Test = Matches("-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----");
const AWS_ACCESS_KEY: Test = Matches(r"\bAKIA[0-9A-Z]{16}\b");
const GOOGLE_API_KEY: Test = Matches(r"AIza[0-9A-Za-z\-_]{35}");
const SLACK_WEBHOOK: Test = Contains("https://hooks.slack.com/services/");
const GITHUB_PERSONAL: Test = Matches("ghp_[a-zA-Z0-9]{36}");
const GOOGLE_OAUTH_SECRET: Test = Matches(r"GOCSPX-[a-zA-Z0-9\-_]{28}");
const STRIPE_LIVE_KEY: Test = Matches(r"\b[sr]k_live_[0-9a-zA-Z]{24,}");
const GITHUB_TOKEN: Test = Matches(r"\bgh[ousr]_[A-Za-z0-9]{36}\b");
const GITHUB_FINE_GRAINED: Test = Matches(r"\bgithub_pat_[A-Za-z0-9_]{82}\b");
const OPENAI_KEY: Test = Matches(r"\bsk-[A-Za-z0-9_-]{10,}T3BlbkFJ[A-Za-z0-9_-]{10,}");
const ANTHROPIC_KEY: Test = Matches(r"\bsk-ant-[a-z0-9]{3,}-[A-Za-z0-9_-]{80,}");
const SLACK_TOKEN: Test = Matches(r"\bxox[baprse]-[0-9A-Za-z-]{10,}");
const SENDGRID_KEY: Test = Matches(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b");
const NPM_TOKEN: Test = Matches(r"\bnpm_[A-Za-z0-9]{36}\b");
const PYPI_TOKEN: Test = Matches(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}");
const GCP_SERVICE_ACCOUNT: Test = Matches(r#""type"\s*:\s*"service_account""#);
const AZURE_STORAGE_KEY: Test = Matches(r"\bAccountKey=[A-Za-z0-9+/]{86}==");
const PUTTY_KEY: Test = Contains("PuTTY-User-Key-File-");
const DATABASE_URI: Test = Matches(
    r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|clickhouse)://[^\s:@/]{1,64}:[^\s:@/]{1,128}@",
);

const CREDENTIALS: &[Leak] = &[
    (
        110_001,
        Critical,
        Certain,
        "Card number in response",
        Card,
        &["leak", "compliance"],
    ),
    (
        110_002,
        Critical,
        High,
        "US social security number in response",
        Matches(r"\b\d{3}-\d{2}-\d{4}\b"),
        &["leak", "compliance"],
    ),
    (
        110_003,
        Critical,
        Certain,
        "AWS access key in response",
        AWS_ACCESS_KEY,
        &["leak"],
    ),
    (
        110_004,
        Critical,
        Certain,
        "Google API key in response",
        GOOGLE_API_KEY,
        &["leak"],
    ),
    (
        110_005,
        Critical,
        Certain,
        "Slack webhook URL in response",
        SLACK_WEBHOOK,
        &["leak"],
    ),
    (
        110_006,
        Critical,
        Certain,
        "GitHub personal access token in response",
        GITHUB_PERSONAL,
        &["leak"],
    ),
    (
        110_007,
        Critical,
        Certain,
        "Google OAuth client secret in response",
        GOOGLE_OAUTH_SECRET,
        &["leak"],
    ),
    (
        110_008,
        Critical,
        Certain,
        "Stripe live API key in response",
        STRIPE_LIVE_KEY,
        &["leak", "compliance"],
    ),
    (
        110_009,
        Critical,
        Certain,
        "GitHub token in response",
        GITHUB_TOKEN,
        &["leak"],
    ),
    (
        110_010,
        Critical,
        Certain,
        "GitHub fine-grained personal access token in response",
        GITHUB_FINE_GRAINED,
        &["leak"],
    ),
    (
        110_011,
        Critical,
        Certain,
        "OpenAI API key in response",
        OPENAI_KEY,
        &["leak"],
    ),
    (
        110_012,
        Critical,
        Certain,
        "Anthropic API key in response",
        ANTHROPIC_KEY,
        &["leak"],
    ),
    (
        110_013,
        Critical,
        Certain,
        "Slack token in response",
        SLACK_TOKEN,
        &["leak"],
    ),
    (
        110_014,
        Critical,
        Certain,
        "SendGrid API key in response",
        SENDGRID_KEY,
        &["leak"],
    ),
    (
        110_015,
        Critical,
        Medium,
        "Twilio account or API key SID in response",
        Matches(r"\b(?:AC|SK)[0-9a-f]{32}\b"),
        &["leak"],
    ),
    (
        110_016,
        Critical,
        Certain,
        "npm access token in response",
        NPM_TOKEN,
        &["leak"],
    ),
    (
        110_017,
        Critical,
        Certain,
        "PyPI upload token in response",
        PYPI_TOKEN,
        &["leak"],
    ),
    (
        110_018,
        Critical,
        High,
        "Google Cloud service account key in response",
        GCP_SERVICE_ACCOUNT,
        &["leak"],
    ),
    (
        110_019,
        Critical,
        Certain,
        "Azure storage account key in response",
        AZURE_STORAGE_KEY,
        &["leak"],
    ),
    (
        110_020,
        Critical,
        High,
        "Database connection string with credentials in response",
        DATABASE_URI,
        &["leak"],
    ),
    (
        110_021,
        Critical,
        Certain,
        "PuTTY private key in response",
        PUTTY_KEY,
        &["leak"],
    ),
    (
        110_022,
        Critical,
        Certain,
        "Private key in response",
        PRIVATE_KEY,
        &["leak"],
    ),
];

const DISCLOSURE: &[Leak] = &[
    (
        110_101,
        Error,
        Medium,
        "Go panic stack trace in response",
        Matches(r"goroutine \d+ \[[a-z ]+\]:"),
        &["leak", "disclosure"],
    ),
    (
        110_102,
        Error,
        Medium,
        "Python traceback in response",
        Contains("Traceback (most recent call last):"),
        &["leak", "disclosure"],
    ),
    (
        110_103,
        Error,
        Medium,
        "Java stack trace in response",
        Matches(r"\bat [a-zA-Z_$][\w$]*(?:\.[\w$]+)+\([\w$]+\.java:\d+\)"),
        &["leak", "disclosure"],
    ),
    (
        110_104,
        Error,
        Medium,
        "PHP error with source path in response",
        Matches(
            r"(?:Fatal error|Parse error|Warning|Notice):[^\n]{0,200}? in [^\n]{0,200}? on line \d+",
        ),
        &["leak", "disclosure", "php"],
    ),
    (
        110_105,
        Error,
        Medium,
        ".NET exception trace in response",
        Matches(r"\bSystem\.[A-Za-z0-9.]+Exception\b[^\n]{0,200}?\bat [A-Za-z0-9_.<>]+\("),
        &["leak", "disclosure"],
    ),
    (
        110_106,
        Error,
        Medium,
        "Ruby backtrace in response",
        Matches(r"\.rb:\d+:in "),
        &["leak", "disclosure"],
    ),
    (
        110_107,
        Error,
        Medium,
        "Database engine error text in response",
        ContainsAny(&[
            "You have an error in your SQL syntax",
            "Unclosed quotation mark after the character string",
            "SQLSTATE[",
            "SQLiteException",
            "psycopg2.",
            "Npgsql.",
            "org.postgresql.util.PSQLException",
            "com.mysql.jdbc.exceptions",
            "Microsoft OLE DB Provider for SQL Server",
            "Warning: mysql_",
            "supplied argument is not a valid MySQL",
        ]),
        &["leak", "disclosure"],
    ),
];

const COMPROMISE: &[Leak] = &[
    (
        110_201,
        Critical,
        High,
        "Unix account file (/etc/passwd) in response",
        Matches(
            r"root:[x*!]?:0:0:[^:\n]{0,256}:[^:\n]{0,256}:[^:\n]{0,256}\r?\n[a-z_][a-z0-9_.-]{0,31}:[x*!]?:\d{1,10}:\d{1,10}:",
        ),
        &["compromise", "lfi"],
    ),
    (
        110_202,
        Critical,
        High,
        "Output of the id command in response",
        Matches(
            r"uid=\d{1,10}\([a-z_][a-z0-9_.-]{0,31}\) gid=\d{1,10}\([a-z_][a-z0-9_.-]{0,31}\) groups=\d{1,10}\(",
        ),
        &["compromise", "rce"],
    ),
    (
        110_203,
        Critical,
        High,
        "Windows win.ini contents in response",
        Matches(r"; for 16-bit app support\r?\n\[fonts\]"),
        &["compromise", "lfi"],
    ),
    (
        110_204,
        Critical,
        High,
        "Windows boot.ini contents in response",
        Matches(r"\[boot loader\]\r?\ntimeout=\d{1,5}\r?\ndefault="),
        &["compromise", "lfi"],
    ),
    (
        110_205,
        Critical,
        High,
        "Cloud instance role credentials in response (SSRF to metadata)",
        Matches(r#""Type"\s{0,8}:\s{0,8}"AWS-HMAC"\s{0,8},\s{0,8}"AccessKeyId""#),
        &["compromise", "ssrf"],
    ),
    (
        110_206,
        Error,
        High,
        "phpinfo() page in response",
        Matches(r"<title>(?:PHP \d[\d.]{0,15} - )?phpinfo\(\)</title>"),
        &["compromise", "disclosure"],
    ),
    (
        110_207,
        Critical,
        High,
        "Process environment (/proc/self/environ) in response",
        Matches(r"(?:PATH|HOME|HOSTNAME|PWD)=[^\x00\n]{0,1000}\x00[A-Z_][A-Z0-9_]{0,63}="),
        &["compromise", "lfi"],
    ),
];

const INBOUND: &[(u32, &str, Test)] = &[
    (111_001, "Private key sent in a request", PRIVATE_KEY),
    (111_002, "AWS access key sent in a request", AWS_ACCESS_KEY),
    (
        111_003,
        "Stripe live API key sent in a request",
        STRIPE_LIVE_KEY,
    ),
    (
        111_004,
        "GitHub personal access token sent in a request",
        GITHUB_PERSONAL,
    ),
    (111_005, "GitHub token sent in a request", GITHUB_TOKEN),
    (
        111_006,
        "GitHub fine-grained personal access token sent in a request",
        GITHUB_FINE_GRAINED,
    ),
    (111_007, "OpenAI API key sent in a request", OPENAI_KEY),
    (
        111_008,
        "Anthropic API key sent in a request",
        ANTHROPIC_KEY,
    ),
    (111_009, "Slack token sent in a request", SLACK_TOKEN),
    (
        111_010,
        "Slack webhook URL sent in a request",
        SLACK_WEBHOOK,
    ),
    (111_011, "Google API key sent in a request", GOOGLE_API_KEY),
    (
        111_012,
        "Google OAuth client secret sent in a request",
        GOOGLE_OAUTH_SECRET,
    ),
    (
        111_013,
        "Google Cloud service account key sent in a request",
        GCP_SERVICE_ACCOUNT,
    ),
    (
        111_014,
        "Azure storage account key sent in a request",
        AZURE_STORAGE_KEY,
    ),
    (111_015, "SendGrid API key sent in a request", SENDGRID_KEY),
    (111_016, "npm access token sent in a request", NPM_TOKEN),
    (111_017, "PyPI upload token sent in a request", PYPI_TOKEN),
    (111_018, "PuTTY private key sent in a request", PUTTY_KEY),
    (
        111_019,
        "Database connection string with credentials sent in a request",
        DATABASE_URI,
    ),
];
