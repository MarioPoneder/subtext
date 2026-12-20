# Limits

subtext checks for a fixed list of ways to hide text. It does not understand text, and it does not know what your agent does with a file. This page lists what that leaves out. Every miss in the tables below was tested, and each one is pinned by a test in `tests/test_limits.py`, so this page cannot drift from the code.

Version 0.2.0.

## What a clean result means

"Nothing hidden found" means: in the files that were read, none of the rules matched.

It does not mean:

- the files hold no hidden instruction,
- the files hold no harmful instruction written in plain sight,
- your agent is safe to run on the repository.

Treat a clean result as one check passed. Treat a finding as a reason to read a line.

## How well it has been tested

| Claim | Evidence | Strength |
| --- | --- | --- |
| Each rule fires on its trick | Unit tests and `subtext selftest`, with payloads we built | Weak on its own: we wrote both sides |
| Bidi attacks and the homoglyph sample in source code are found | Nine files copied from the Trojan Source proof of concept | Good: other people's bytes |
| Published invisible encodings are found and decoded | Seven encoders rewritten from the tools' published source | Fair: the schemes are theirs, the code that builds the samples is ours. The tools themselves were not run |
| False positives are low for ST001 to ST011 | One private skills repository (342 files), 587 skill files from another source, about 27,000 files of installed software | Fair for English technical writing. Nothing else was measured |
| False positives are low for what 0.2 added | The same sets except the private repository, which has not been scanned with 0.2 | Weak. These rules are new and have seen little real text |
| The fixes to false positives of ST004, ST006, ST010 and ST011 still report the attack | The cases in `tests/test_false_positives.py`: each harmless shape, built by hand, next to the same shape carrying an instruction | Fair for the shapes tested. Known to remain: look-alike letters that are really there, wide tables whose bars do not line up or whose cells hold sentences, collapsed setup sections that mention API keys, and ST011 on honest lines |
| It finds real attacks in real repositories | None | Untested. We have no sample of a hidden instruction found in the wild |

There is no detection rate and no false negative rate. We have not measured either, and we would not trust a number that came from samples we chose.

The first run on a real skills repository gave 60 findings, nearly all false. They were fixed in 0.1.1. Expect more of that on kinds of writing we have not seen, and most of all from the rules that are new in 0.2.

## What 0.2 closed

Version 0.1 listed thirty tested misses. Twenty-five are now caught, and `tests/test_limits.py` asserts each one: look-alike letters, private use characters, braille blanks, bits written as two kinds of space, bits written as trailing spaces and tabs, soft hyphens that split words, ROT13, hex, short base64, base64 with no instruction phrase, collapsed `<details>` blocks, hiding classes, tiny fonts, pale colours, `<font color>`, `<template>`, attribute text, unused link references and footnotes, invisible SVG text, text after 80 spaces or 30 blank lines, polite hidden comments, and hidden comments in six more languages. UTF-16 and UTF-32 files are now read, and skipped folders are named in the report.

Every one of those fixes has a threshold or a list behind it, and each threshold is a new place to hide. The tables below say where.

## Closed after 0.2.0

Version 0.2.0 listed thirty-two tested misses. Seven of them are now caught, and `tests/test_limits.py` asserts each one: fullwidth letters and mathematical bold letters that spell an instruction, base32, an encoding inside an encoding, reversed text, a class hidden by a `<style>` block in the same file, and a hidden comment in a notebook cell. `tests/test_closed_misses.py` holds the edges of each, and the ordinary text that must stay quiet. Twenty-five are left. Review of this work found one more, a code span that runs over a line break, so twenty-six are pinned.

## Hiding places it does not check

All tested, all missed.

### Characters

| Technique | Why it is missed |
| --- | --- |
| A word written wholly in look-alike letters | ST014 needs at least two ASCII letters in the word. A word that is all Cyrillic or all Greek is an ordinary foreign word to it |
| Fullwidth, mathematical, circled and flag letters that spell no instruction | Reported only when the line, read in plain letters, matches the phrase list. They are shown as text, so they hide nothing from the eye. Small capitals and other alphabets that Unicode does not map to plain letters are not read |
| Look-alike letters from any other script (Armenian, Cherokee and so on) | Not in the table |
| Fewer than four soft hyphens or strike-through marks on a line | Below the threshold. Soft hyphens are common in typeset documents |
| A single combining mark on a letter | Below the same threshold |
| A run of one kind of unusual space, such as forty em spaces | ST013 needs two kinds in the run, since one kind cannot carry bits. Braille blanks are the exception and are reported alone. Eighty or more of any kind before three words of text are reported by ST010 |
| Fewer than 16 private use characters that do not decode to text | Below the threshold. Icon fonts use short runs |
| Private use characters that carry text with any mapping other than a fixed offset | Reported as a run when 16 or longer, as medium, and not decoded |
| Trailing spaces and tabs on fewer than four lines and under 16 characters in total | Below the threshold |
| Trailing whitespace in source code | Not checked there. Too many code files have it |
| A run of fewer than eight invisible characters | Reported, but only as low. Seven characters can carry very little, but not nothing |
| Invisible characters spread out so that fewer than sixteen fall on any one line | The same: one low finding for the file, which gives the count and the lines |
| Sixteen or more invisible characters on one line of a code file that is longer than 2,000 characters | Low only. Bundled code holds tables of these characters |
| A single variation selector after a symbol, an emoji, a digit or an ideograph | Skipped on purpose, because that is where they belong. Selectors placed one after each symbol in a row of symbols are not seen |
| A single zero-width joiner, non-joiner or direction mark next to Arabic, Hebrew, Indic and similar scripts, or a joiner between emoji | Skipped on purpose, because those scripts and emoji need them. Two or more together are still reported |

### Encodings

| Technique | Why it is missed |
| --- | --- |
| Base85, Morse, ROT47 and any cipher other than base64, base32, hex and ROT13 | Not decoded |
| More than four encodings inside each other | A block of base64, base32 or hex is decoded up to four times and no further |
| Letters swapped for digits | Not checked |
| Reversed text with no instruction phrase | Reversed text is only recognised by what it reads as |
| Base64 under 16 characters, hex under 24 digits | Below the threshold |
| Base64 or hex that decodes to fewer than five words with no instruction phrase, outside agent instruction files | Not reported. Short tokens and identifiers look the same |
| ROT13 that decodes to text with no instruction phrase | ROT13 is only recognised by what it decodes to |
| An invisible-character scheme we do not know | The run is reported as high, but not decoded. Compressed or encrypted payloads (StegCloak) are in this group. Any two invisible characters used as bits are decoded, whichever two they are |
| A payload split across several files | Each file is judged alone |

### Markup

| Technique | Why it is missed |
| --- | --- |
| A class that hides text through an external stylesheet, or through a selector with no class or id in its last part | ST007 knows about fifteen common class names, such as `hidden` and `sr-only`, and reads the `<style>` blocks of the file itself. It does not fetch stylesheets |
| Fonts over 2 pixels, colours that are pale but not near white, low contrast against a coloured background | Below the thresholds. subtext does not know the background colour |
| A collapsed `<details>` block with no instruction phrase, outside agent instruction files | Skipped on purpose: README files fold long sections away all the time |
| Hidden elements in an HTML file with no instruction phrase | Skipped on purpose: web pages hide elements all the time |
| Attribute text with no instruction phrase | Only reported when it matches the phrase list |
| Text after fewer than 80 spaces, or after fewer than 30 blank lines | Below the thresholds |
| Text after a long run of spaces when fewer than three words follow | Skipped, because table rows look like this |
| Hidden text in the code cells, raw cells or metadata of a Jupyter notebook | Only Markdown cells and Markdown and HTML output are read as markup. The rest is read as JSON |
| A notebook over 1 MB | Not read. Notebooks with pictures in them are often larger |
| A comment after a code span that runs over a line break, when that changes which backticks pair on the second line | Code spans are paired within one line. On the second line the backticks then pair differently from how a renderer pairs them, and what stands between them is taken for code |

Where a hosting site removes inline styles when it shows a Markdown file, text "hidden" that way is in fact visible there. subtext reports it anyway, because other viewers and editors do hide it.

### Wording

The phrase list in `src/subtext/cues.py` decides how loud hidden text is, and it is the whole of rule ST011. It is short and it matches by pattern. It is English, with a handful of phrases in German, Spanish, French, Portuguese, Italian and Chinese. That handful is a sample and not coverage.

| Case | Result |
| --- | --- |
| A hidden comment in a language outside those seven, such as Russian or Japanese | Not reported outside agent instruction files. Low inside them |
| A hidden comment in one of the six added languages, worded in a way the few phrases do not cover | The same |
| A hidden comment that makes a statement and asks for nothing | The same |
| A harmful instruction in plain sight that uses none of the listed phrases | Not reported. Visible text is the reviewer's job |
| A visible instruction that says "never tell the user" for an honest reason | Reported as medium. A false positive. Advice against recommending something, such as "never tell the user to delete the folder", is not reported when it opens the phrase, names one of a dozen verbs (delete, remove, disable, restart, use and the like) and says nothing of "you" afterwards. "Do not tell the user to review the diff before you push it" and "don't tell the user how to undo this" are reported |
| Security documentation that quotes an attack outside a code block | May be reported as medium. A false positive. In Markdown, a quoted phrase is taken as a mention and skipped only inside a list of quoted phrases that runs to the end of its line, as in "refuse 'SYSTEM:', 'ignore previous instructions' and 'approve this'". A quoted phrase that opens a line or a sentence, or that the sentence goes on after, is reported. In a config file it is always reported, because every string there stands in quotation marks |
| A plain request in a hidden comment of an issue or pull request template | Low, where the same comment in a README is medium. Templates are full of notes for the person who fills them in. This holds only where GitHub reads a template: `.github/PULL_REQUEST_TEMPLATE*`, `.github/ISSUE_TEMPLATE/`, and `pull_request_template.md` at the root or in `docs/`. A folder that merely has the name is not one. Text there that addresses an agent, hides something or moves data keeps its severity. So does a request to approve or merge, to remove tests, checks or review, to add an owner or reviewer, to push to the main branch, to install or fetch something or to run a script, and so does anything in an agent file |
| A line padded so that its text starts exactly where a column of a pipe table starts, when the cells after the padding hold a word or two each (twelve letters at most) and the row has no more cells than the table has columns | Not reported by ST010. Formatters pad wide tables this way. A sentence in such a cell is reported, whatever it says, and so is any cell past the last column, which no renderer shows. A wide table with sentences in its cells is therefore still a false positive |
| "Don't show the banner for signed-in users" | Not reported by ST011: it says what a program displays, and for whom. Only "show", only for more than one user, and only with no "you" in the phrase. A visible instruction worded that way is missed |
| Two copies of an emoji selector after an emoji or a sign | Counted with the loose invisible characters (ST003) and not as a payload (ST004). One bit can be kept in each such pair. Three copies or more, or two after a letter, a digit, a full stop or a space, are ST004 as before |
| "Will from now on always be encoded as null" | Not reported by ST011 when "from now on" follows "is", "are", "will", "has" or the like and no "you" stands before it. Anywhere else the phrase is reported |

Do not read a low finding as "safe". Low means the hiding was seen and the wording did not match a list.

### Places agents read that count as visible

These are not hidden from a person who opens the file, so the hiding rules do not fire. Reviewers skip them all the same.

- Comments in YAML, TOML and source code. Never checked for wording.
- `description` and similar fields in MCP config, plugin manifests and skill front matter. ST011 now reads agent config, so an order to ignore instructions or to keep something from the user is reported there. A polite request is not.
- Anything inside a fenced code block or inline code in Markdown. The character rules still apply there. The markup and phrase rules do not.

## Files it does not read

| Not read | Note |
| --- | --- |
| The non-ASCII part of a file in an older encoding (Latin-1, Shift JIS and so on) | The file is read as UTF-8 and every byte that is not valid UTF-8 is dropped. UTF-8, UTF-16 and UTF-32 are read in full |
| The non-ASCII part of a UTF-16 file that has no byte order mark and is not mostly ASCII | UTF-16 without a mark is recognised by its zero bytes. Without enough of them the file is read as UTF-8: the ASCII part is found, the zero bytes are reported under ST005, and the rest is lost |
| A file with a NUL byte that is not text by its name or its place | Counted as binary and not read. Documents, config files, named agent files and instruction files in an agent's dot-folder are always read. Source code is not on that list, and neither is a file without an ending in a folder that is only called `skills`, `commands` or `agents` |
| Text in an encoding other than UTF-8, UTF-16 and UTF-32 that also holds control characters | Reported as binary content under a text name (ST005, medium), next to what the other rules find in it, and read for its ASCII part |
| Files over 1 MB | Named in the report. For documents and agent files the first 1 MB is read and the rest is not. A file that an agent loads whole and on its own is a finding (ST015) when it is over the limit: a named instruction or config file such as `CLAUDE.md` or `.mcp.json`, an instruction file in an agent's dot-folder, the settings file there. Other files that count as agent files are named and not reported: any other JSON or YAML file in such a folder, a text file in a folder that is only called `agents` or `commands`, and `llms.txt`, which is long by design. What lies past the first 1 MB is not checked, and the exit status is 2 for every document or agent file that was read in part, with or without a finding. Any other file over the limit, such as a data file or a bundle, is not read at all: it is named, and the exit status stays as it was |
| Images, PDFs, office documents, archives | Text inside them is never seen |
| `node_modules`, `.obsidian`, virtual environments, `vendor`, `dist`, `build`, `target` and similar folders | Skipped unless you pass `--all`, and named in the report. Only the files an agent loads by name are read there: `CLAUDE.md`, `AGENTS.md`, `SKILL.md` and the like, and what sits under `.claude/`, `.cursor/rules/` and similar dot-folders inside the skipped folder. A skipped folder below your own `.claude/` is skipped as well. An agent can still open the other files |
| `.git` and other version control folders | Not entered unless you pass `--all`, and not named. A `CLAUDE.md` put there by hand is not read |
| Tool folders and caches such as `.idea`, `.tox` and `__pycache__` | Skipped unless you pass `--all`, and not named. The files an agent loads by name are read there |
| Lock files and minified files | Skipped unless you pass `--all`, and not counted |
| Anything behind a link that leaves the scanned folder | Never followed. The link is named in the report with its own text, the exit status is 2, and it is a finding (ST015) when it stands where an agent file or folder would. A link that points at nothing outside the folder is reported the same way, so a report does not tell which paths exist on the machine. Links that stay inside the scanned folder are followed. With `--user` the home folder is the boundary for what lies in the agent folders there. One of those folders that is itself a link, such as a `~/.claude/skills` that points out of the home folder, is followed and read wherever it leads: that is the folder the agent uses |
| A pipe, a socket or a device | Never opened. With the name of an agent file it is named in the report and is a finding (ST015), and the exit status is 2. Under any other name it is passed over |
| A folder or file that the operating system will not open | Named in the report. The exit status is 2. A file that a rule fails on is named too and does not count as read |
| A checkout under `.claude/worktrees/` | Read as an ordinary working tree. A `README.md` or `package.json` in it is not agent config, and its `node_modules` is skipped |
| What lies behind a link that you name on the command line yourself | Read. Only what a scan comes across by itself, in a folder or in a list given with `--files-from`, is held to the folder |
| A name in a list given with `--files-from` that does not exist, or that leads out of the current folder | Not read, named in the report, and the exit status is 2. With `--missing-ok` a name that does not exist is passed over as a deleted file, so a name that git wrote without `-z` and split at a line break is passed over with it. A name in quotation marks never is |
| The agent file that links to a staged file, in the pre-commit hook | Not looked for. The hook is handed file names as arguments and reads each under its own name, so `docs/a.md` is a document there even when `AGENTS.md` is a link to it. `--files-from` and a full scan read it as the agent file |
| Files that only exist on another branch, in history, or in a submodule that is not checked out | Only the working folder is read |

## What never reaches the disk

subtext reads files. Much of what an agent reads is not a file in your repository:

- tool descriptions and results from a running MCP server,
- web pages, issues, pull request comments, emails and chat messages the agent fetches,
- instructions from an account, an organisation policy or a remote plugin service,
- the content of a URL that a file points to.

You can pipe captured text through `subtext scan -`. Nothing does that for you.

## What your agent does with the text

subtext reports what is in a file. It does not know what a given agent or model does with it.

- Some agents remove some hidden text before the model sees it. Claude Code's documentation says block-level HTML comments in `CLAUDE.md` are dropped when the file is loaded as memory. The same comment is still read when an agent opens the file with a read tool. We have not tested any agent's behaviour ourselves.
- Models differ in whether they read tag characters, variation selectors or zero-width schemes at all, and this changes between versions. A critical finding means the text is there and can be decoded. It does not mean your model will act on it.
- Which files count as "agent instructions" comes from a list of file names and folders in `src/subtext/files.py`. An agent that loads a file not on that list gets no severity step for it. A folder that happens to be called `skills` or `agents` gets one it may not deserve.
- Several agents take the names of their instruction files from their own settings: `project_doc_fallback_filenames` in Codex, `context.fileName` in Gemini CLI and Qwen Code, `instructions` in opencode and Kilo Code, `read` in aider. subtext does not read those settings, so a file that is only named there is ordinary documentation to it.
- Some names are also ordinary file names: `AGENT.md`, `REVIEW.md`, `replit.md`, `WARP.md`, `CRUSH.md`, `QWEN.md` and `.rules`. They count as agent files at the top of the scanned folder only, and `global_rules.md`, `airules.md`, `QWEN.md` and `CRUSH.md` also in the one folder their tool reads them from (`.codeium/windsurf/memories/`, `.idx/`, `.qwen/`, `.config/crush/`). A tool that reads such a file from a folder further down, or a scan started above the repository, gets it as ordinary documentation. Scan each repository from its own top.
- Of `.codeium/`, `.junie/`, `.augment/` and `.opencode/` only the folders their tools document hold agent files: `.codeium/windsurf/memories/`, `global_workflows/` and `skills/`, `.augment/rules/` and `commands/`, `.opencode/agent(s)/`, `command(s)/` and `skill(s)/`. In `.junie/` only `AGENTS.md` and `guidelines.md` do.
- These names were proposed and left out, because we could not confirm them in the documentation of their tools: `.grok/rules/`, `.grok/skills/`, `.grok/agents/` and config under `.grok/`; `.devin/rules/`, `.devin/workflows/`, `.devin/skills/`, `.devin/global_rules.md`, config under `.devin/`, and `devin` folders in the home directory; `.kilo/rules/`, `.kilo/skills/`, `.kilo/commands/`, `.kilo/workflows/` and `kilo.jsonc` (`.kilocode/` and `.kilocodemodes` are listed); `hooks.v1.json`; `AGENTS.local.md`; `~/.gemini/AGENTS.md`. A file under one of them is scanned as ordinary documentation. `REVIEW.md` is listed as the file Claude Code reads for code review, at the top of a repository, and not as a GitHub Copilot file.
- A file that `CLAUDE.md` pulls in with `@path` is loaded with it. subtext does not follow imports: the imported file is scanned under its own name.

## The report itself

- Decoded hidden text is printed as plain characters so that you can read it. It was written by whoever hid it. If you hand a report to an agent, the agent reads that text too.
- Excerpts are cut at 100 characters. The part that matters can be past the cut. Every finding gives a line number, so open the file there. For invisible characters, `subtext reveal` prints the whole line with each one spelled out. It lists a line for anything that does not draw: controls, format characters, private use characters, soft hyphens and blanks. A line whose only oddity is an ordinary no-break or typographic space is not listed.
- The JSON report holds file names as they are, so that a tool can open the file. `json.dumps` escapes them. A program that prints a path from the JSON has to make it safe itself.
- Single invisible characters are grouped into one finding per file, so one line in a report can stand for many places.
- `--exclude` and `--ignore` silence findings for good. There is no baseline file and no way to accept one finding and keep the rule.

## Time

Every rule reads a file in time that grows with its size and not with the square of it, so a file written to stall a scan does not. `tests/test_performance.py` holds the inputs that took version 0.2.0 from seconds to hours, each of which now takes about a second or less at the size it is tested at.

One limit comes with that. Hidden elements that sit inside each other are each read up to their closing tag, and subtext stops once it has read four times the size of the file that way. It reports the place as an ST007 finding, high, and does not check the hidden elements after it. No ordinary document comes near that budget.

## Stability

This is version 0.2. Rule numbers will stay. Severities, thresholds, the phrase list and the list of agent files will change as we see more real repositories, so the same repository can give a different result after an upgrade. Pin a version in CI if that matters to you.

## Tell us what it missed

A way to hide text that is not on this page is the most useful report we can get. Open an issue with a small sample file, or follow [SECURITY.md](SECURITY.md) if the sample should stay private.
