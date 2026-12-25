//! BotFather-style command parsing.
//!
//! Pure, synchronous, unit-testable: one message body → one [`Command`]. The
//! conversational state machine (`/newbot` → ask name → ask username) lives in
//! the bot runtime, which holds the per-sender in-flight flow; this module only
//! classifies a single message.

/// How a user refers to an existing bot in a command argument: a localpart or
/// a full MXID, stored without the leading `@`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BotRef(pub String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `/help` — usage.
    Help,
    /// `/start` — greeting (`BotFather` sends a welcome).
    Start,
    /// `/cancel` — abort the current conversational flow.
    Cancel,
    /// `/newbot` — conversational when all fields are `None`; one-shot when a
    /// name (and optionally `@username` / `--avatar`) is supplied inline.
    NewBot {
        name: Option<String>,
        username: Option<String>,
        avatar: Option<String>,
    },
    /// `/mybots` — list managed bots.
    MyBots,
    /// `/token <bot>` — mint a fresh token (shown once; documented divergence).
    Token(BotRef),
    /// `/revoke <bot>` — regenerate (revoke old + return new).
    Revoke(BotRef),
    /// `/deletebot <bot>` — revoke + deactivate.
    DeleteBot(BotRef),
    /// `/setname <bot> <name…>`.
    SetName(BotRef, String),
    /// `/setuserpic <bot> <https-url>`.
    SetUserpic(BotRef, String),
    /// A recognized command shape but with missing/invalid arguments; the
    /// `String` is a user-facing hint.
    Usage(String),
    /// Not a slash command — free text (e.g. an answer in a conversational
    /// flow, or chatter to ignore).
    Plain(String),
}

impl Command {
    /// The command's metric label.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Help => "help",
            Self::Start => "start",
            Self::Cancel => "cancel",
            Self::NewBot { .. } => "newbot",
            Self::MyBots => "mybots",
            Self::Token(_) => "token",
            Self::Revoke(_) => "revoke",
            Self::DeleteBot(_) => "deletebot",
            Self::SetName(..) => "setname",
            Self::SetUserpic(..) => "setuserpic",
            Self::Usage(_) => "usage",
            Self::Plain(_) => "text",
        }
    }

    /// Parse one message body. Leading/trailing whitespace is ignored.
    ///
    /// Commands work **with or without** a leading `/`. This matters on Matrix:
    /// clients like Element intercept a leading `/` as a *client* slash-command
    /// and never deliver it, so a Telegram-style `/newbot` would require the
    /// user to escape it (`//newbot`) or "send as message". Accepting a bare
    /// `newbot` keeps the `BotFather` UX natural in any client. A leading `/` is
    /// still accepted (and `//` collapses to one) for muscle memory.
    ///
    /// A bare word that isn't a known command is treated as [`Command::Plain`]
    /// (e.g. a conversational answer or chatter); a slash-prefixed unknown word
    /// is flagged as [`Command::Usage`].
    pub fn parse(body: &str) -> Self {
        let body = body.trim();
        if body.is_empty() {
            return Self::Plain(String::new());
        }
        // Split the command word from the remainder. Tolerate a leading `/`
        // (any number) and Telegram-style `/cmd@BotName` suffixes.
        let mut parts = body.splitn(2, char::is_whitespace);
        let raw_cmd = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("").trim();
        let had_slash = raw_cmd.starts_with('/');
        let cmd = raw_cmd
            .trim_start_matches('/')
            .split('@')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();

        match cmd.as_str() {
            "help" => Self::Help,
            "start" => Self::Start,
            "cancel" => Self::Cancel,
            "mybots" | "list" => Self::MyBots,
            "newbot" | "create" => parse_newbot(rest),
            "token" => one_ref(rest, Command::Token, "token <bot>"),
            "revoke" | "rotate" => one_ref(rest, Command::Revoke, "revoke <bot>"),
            "deletebot" | "delete" => one_ref(rest, Command::DeleteBot, "deletebot <bot>"),
            "setname" => ref_and_value(rest, "setname <bot> <new name>", Command::SetName),
            "setuserpic" | "setavatar" => {
                ref_and_value(rest, "setuserpic <bot> <https-url>", Command::SetUserpic)
            }
            // A slash-prefixed unknown token is a typo'd command; a bare
            // unknown word is just text (a flow answer or chatter).
            other if had_slash => Self::Usage(format!(
                "Unknown command `/{other}`. Send `help` for the list."
            )),
            _ => Self::Plain(body.to_owned()),
        }
    }
}

/// `/newbot` one-shot: `<Name…> [@username] [--avatar <url>]`. With no args it
/// starts the conversational flow (all fields `None`). A username or avatar
/// without a name, or `--avatar` without a URL, is a usage error.
fn parse_newbot(rest: &str) -> Command {
    if rest.is_empty() {
        return Command::NewBot {
            name: None,
            username: None,
            avatar: None,
        };
    }
    let mut username = None;
    let mut avatar = None;
    let mut name_words: Vec<&str> = Vec::new();

    let mut tokens = rest.split_whitespace();
    while let Some(tok) = tokens.next() {
        if tok == "--avatar" {
            let Some(url) = tokens.next() else {
                return newbot_usage();
            };
            avatar = Some(url.to_owned());
        } else if let Some(u) = tok.strip_prefix('@') {
            // `@username` or `@username:server` — keep the localpart only.
            username = Some(u.split(':').next().unwrap_or(u).to_owned());
        } else {
            name_words.push(tok);
        }
    }
    if name_words.is_empty() {
        return newbot_usage();
    }
    Command::NewBot {
        name: Some(name_words.join(" ")),
        username,
        avatar,
    }
}

fn newbot_usage() -> Command {
    Command::Usage("Usage: `newbot <Name> [@username] [--avatar <https-url>]`".to_owned())
}

fn one_ref(rest: &str, make: fn(BotRef) -> Command, usage: &str) -> Command {
    if rest.is_empty() || rest.contains(char::is_whitespace) {
        Command::Usage(format!(
            "Usage: `{usage}`, where `<bot>` is the username or Matrix ID shown by `mybots`"
        ))
    } else {
        make(BotRef(normalize_ref(rest)))
    }
}

fn ref_and_value(rest: &str, usage: &str, make: fn(BotRef, String) -> Command) -> Command {
    let mut parts = rest.splitn(2, char::is_whitespace);
    let bot = parts.next().unwrap_or("").trim();
    let value = parts.next().unwrap_or("").trim();
    if bot.is_empty() || value.is_empty() {
        Command::Usage(format!("Usage: `{usage}`"))
    } else {
        make(BotRef(normalize_ref(bot)), value.to_owned())
    }
}

fn normalize_ref(arg: &str) -> String {
    arg.strip_prefix('@').unwrap_or(arg).to_owned()
}

/// Normalize a requested name/username into a valid Matrix localpart that
/// **ends in `bot`** (`BotFather`'s rule).
///
/// - lowercased; only `[a-z0-9._=-]` kept (other chars, incl. spaces, dropped);
/// - a trailing `bot` is ensured (appended if absent);
/// - returns `None` if nothing usable remains.
pub fn normalize_localpart(requested: &str) -> Option<String> {
    let stripped = requested.strip_prefix('@').unwrap_or(requested);
    // If a full MXID slipped in, keep only the localpart.
    let stripped = stripped.split(':').next().unwrap_or(stripped);
    let mut s: String = stripped
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '=' | '-'))
        .collect();
    // Trim separator chars off the ends — they read badly on a username.
    let s_trimmed = s.trim_matches(|c| matches!(c, '.' | '_' | '=' | '-'));
    if s_trimmed.is_empty() {
        return None;
    }
    s = s_trimmed.to_owned();
    if !s.ends_with("bot") {
        s.push_str("bot");
    }
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_simple_commands() {
        assert_eq!(Command::parse("/help"), Command::Help);
        assert_eq!(Command::parse("  /start "), Command::Start);
        assert_eq!(Command::parse("/cancel"), Command::Cancel);
        assert_eq!(Command::parse("/mybots"), Command::MyBots);
        // Aliases.
        assert_eq!(Command::parse("/list"), Command::MyBots);
    }

    #[test]
    fn tolerates_command_at_suffix() {
        assert_eq!(Command::parse("/help@botfather"), Command::Help);
    }

    #[test]
    fn commands_work_without_a_leading_slash() {
        // Element eats a leading `/`, so bare command words must work.
        assert_eq!(Command::parse("help"), Command::Help);
        assert_eq!(
            Command::parse("newbot"),
            Command::NewBot {
                name: None,
                username: None,
                avatar: None
            }
        );
        assert_eq!(Command::parse("mybots"), Command::MyBots);
        assert_eq!(
            Command::parse("token digestbot"),
            Command::Token(BotRef("digestbot".into()))
        );
        // `//newbot` (Element's escape → literal `/newbot`) also works.
        assert_eq!(
            Command::parse("//newbot"),
            Command::NewBot {
                name: None,
                username: None,
                avatar: None
            }
        );
    }

    #[test]
    fn bare_unknown_is_plain_but_slashed_unknown_is_usage() {
        assert_eq!(
            Command::parse("hello there"),
            Command::Plain("hello there".into())
        );
        assert!(matches!(Command::parse("/frobnicate"), Command::Usage(_)));
    }

    #[test]
    fn plain_text_is_not_a_command() {
        assert_eq!(
            Command::parse("make me a bot"),
            Command::Plain("make me a bot".into())
        );
    }

    #[test]
    fn newbot_conversational_when_bare() {
        assert_eq!(
            Command::parse("/newbot"),
            Command::NewBot {
                name: None,
                username: None,
                avatar: None
            }
        );
    }

    #[test]
    fn newbot_oneshot_parses_name_username_avatar() {
        let c = Command::parse("/newbot Weekly Digest @digestbot --avatar https://x/y.png");
        assert_eq!(
            c,
            Command::NewBot {
                name: Some("Weekly Digest".into()),
                username: Some("digestbot".into()),
                avatar: Some("https://x/y.png".into()),
            }
        );
    }

    #[test]
    fn newbot_oneshot_does_not_drop_arguments() {
        for text in [
            "newbot @foo_bot",
            "newbot --avatar https://x/y.png",
            "newbot Foo --avatar",
        ] {
            assert!(matches!(Command::parse(text), Command::Usage(_)), "{text}");
        }
    }

    #[test]
    fn newbot_oneshot_name_only() {
        assert_eq!(
            Command::parse("/newbot Weekly Digest"),
            Command::NewBot {
                name: Some("Weekly Digest".into()),
                username: None,
                avatar: None
            }
        );
    }

    #[test]
    fn token_revoke_delete_take_a_ref() {
        assert_eq!(
            Command::parse("/token @digestbot"),
            Command::Token(BotRef("digestbot".into()))
        );
        assert_eq!(
            Command::parse("/revoke digestbot"),
            Command::Revoke(BotRef("digestbot".into()))
        );
        assert_eq!(
            Command::parse("/deletebot digestbot"),
            Command::DeleteBot(BotRef("digestbot".into()))
        );
    }

    #[test]
    fn missing_args_yield_usage() {
        assert!(matches!(Command::parse("/token"), Command::Usage(_)));
        // The first word alone could name a different bot.
        assert!(matches!(
            Command::parse("/deletebot Weekly Digest"),
            Command::Usage(_)
        ));
        assert!(matches!(
            Command::parse("/setname digestbot"),
            Command::Usage(_)
        ));
    }

    #[test]
    fn setname_splits_ref_and_value() {
        assert_eq!(
            Command::parse("/setname digestbot Weekly Digest"),
            Command::SetName(BotRef("digestbot".into()), "Weekly Digest".into())
        );
    }

    #[test]
    fn localpart_appends_bot_and_slugifies() {
        assert_eq!(
            normalize_localpart("Weekly Digest").as_deref(),
            Some("weeklydigestbot")
        );
        assert_eq!(
            normalize_localpart("tetris_bot").as_deref(),
            Some("tetris_bot")
        );
        assert_eq!(normalize_localpart("MyBot").as_deref(), Some("mybot"));
        // Already ends in bot → unchanged (besides casing).
        assert_eq!(
            normalize_localpart("digestbot").as_deref(),
            Some("digestbot")
        );
    }

    #[test]
    fn localpart_handles_mxid_and_at() {
        assert_eq!(
            normalize_localpart("@digest:example.org").as_deref(),
            Some("digestbot")
        );
    }

    #[test]
    fn localpart_rejects_empty() {
        assert_eq!(normalize_localpart("   "), None);
        assert_eq!(normalize_localpart("@@@"), None);
    }
}
