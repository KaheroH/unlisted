# unlisted

Finds where your personal information is listed online, asks the sites to remove it, and tracks each listing until it's gone, with a TUI to see and act on what it found.

A weekly scan (`unlisted scan`) checks a catalog of people-search and data-broker sites, looks the same sites up in the search index when they block direct requests, runs general web queries for your name, phone numbers and email addresses, and checks those addresses against Have I Been Pwned. Brokers that take opt-outs by email get one from an alias mailbox. Brokers that only take web forms become tasks in the TUI. An hourly `unlisted mail` sends what's queued and reads replies, following confirmation links that pass a strict policy (see `src/mail/links.rs`).

Every listing is re-checked: 30 days after a request, a listing that's still up gets one follow-up, then it's marked unresolved. A listing absent from two scans in a row is marked removed, and one that comes back is marked relisted and starts again.

## What it can and can't see

From htpc on 2026-12-25, 18 of 21 broker search pages returned HTTP 403 bot challenges to plain HTTP. Spokeo returned parseable results. unlisted doesn't try to get past challenges. A blocked broker is looked up with a Brave `site:` query instead, which shows what the search index has for that domain, and when that's not set up either, the broker becomes a "check by hand" task.

Few brokers take opt-outs by email (Intelius/PeopleConnect, which covers about 20 brands, MyLife, SpyFly, Ancestry). Most use web forms, often with CAPTCHAs, email confirmation or a phone call. Those stay manual: the TUI holds the URL, copies it over OSC 52, and tracks the outcome. Fill those forms in with the alias address, so their confirmation mail reaches the hourly reader.

No privacy law is cited in requests. Wisconsin has no comprehensive consumer privacy law (AB 172 and SB 166 died in March 2026), and California's DROP is limited to verified California residents.

## Commands

```
unlisted [tui]                 the TUI
unlisted scan [--dry-run] [--flow]
unlisted mail [--dry-run]
unlisted catalog
unlisted check [--mail]
```

`--dry-run` discovers and reconciles but sends no mail and follows no links. `--flow` shows the data-flow view while a scan runs. `check --mail` logs in to SMTP and IMAP.

### With tend

`scan --outcome` and `mail --outcome` print a tend outcome as the last line of stdout, for the tend dispatcher, which runs both when the timers' tasks come due. Each finding that needs you becomes a follow-up task under `life.actions.unlisted`: `unlisted: <what> on <broker> (<profile id>)`, due when unlisted next expects to act on it. Follow-ups that a later run no longer reports are completed. No profile values (names, addresses, phones, emails) go into the tasks or the outcome, only the broker, the status and the profile ID.

## TUI

Three views along one hierarchy, left to right: sources with counts, the selected source's findings (the "All sources" row shows every finding), and the selected finding with its fields, requests, links from replies, and its timeline. Narrow terminals show the focused view and its child, or only the focused one; `h`/`i` move along. Keys are classic Colemak: `n`/`e` move down and up, `N`/`E` a page, `g`/`G` to the ends. `F` opens the data-flow view (flowmap). `?` lists the keys.

`CSZPERA` marks which of city, street, zip, phone, email, relative and age a listing shares with the profile. Lower case means the query supplied that field (a city-scoped search page prints the city on every card), so it doesn't count towards `auto_min_fields`.

## Files

- Config: `~/.config/unlisted/config.toml` (or `$UNLISTED_CONFIG`). See `examples/config.toml`.
- Profile and credentials: `profile_file`, rendered by sops-nix. See `examples/profile.toml`.
- Store: `~/.local/state/unlisted/unlisted.db` (SQLite, WAL, directory mode 0700).
- Logs: `~/.local/state/unlisted/logs/unlisted-{scan,tui,cli}.<date>.jsonl`, filter `UNLISTED_LOG`. Profile values, search URLs, page text and mail bodies are never logged.

Trace IDs: each scan and each TUI action has one. It's stored on every event row it writes, a TUI `r` passes its trace ID to the scan through a `scan_requests` row, and replies are tied to the request's trace through their In-Reply-To. Trace IDs are never sent to third parties.

## Dependencies outside Rust

SQLite (C, through `rusqlite`): the scan and the TUI are separate processes sharing one store, and SQLite's WAL mode gives concurrent readers with one writer. The pure-Rust options either lock the file to one process (redb) or aren't stable yet (Limbo/Turso), so a rewrite isn't practical today. `ring` contains C and assembly. It's used instead of aws-lc-rs to avoid needing cmake, as in arrtui.

## Licence

Code: MIT. `brokers.toml`: CC BY-NC-SA 4.0, adapted from the [Big Ass Data Broker Opt-Out List](https://github.com/yaelwrites/Big-Ass-Data-Broker-Opt-Out-List) by Yael Grauer. Breach data shown from HIBP is CC BY 4.0, from haveibeenpwned.com.
