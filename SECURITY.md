# Security policy

## Report a vulnerability

Report a vulnerability in private: open the **Security** tab of this repository and select **Report a vulnerability**. Do not open a public issue for it.

Include the commit you tested, your platform, a file that shows the problem, and what happened.

## Supported versions

Only the latest commit on `main` gets security fixes.

## Scope

subtext makes the promises below. A break in any of them is a vulnerability:

- An invisible or control character from a scanned file, or from the name of a file or folder, appears in a report, in text, Markdown or JSON. Reports must be safe to print and to paste. In JSON a file or folder name is kept exact, so that a program can find the file, and is written as a JSON escape: the report holds no such character, and a program that decodes a name and prints it must make it safe itself.
- Text from a scanned file, or the name of one, is rendered as a link, an image or HTML when the Markdown report is viewed.
- A file that subtext scans, or the name of one, makes the scan stop or makes printing the report fail.
- A file that should have been read was not, and the exit status is 0 all the same.
- subtext runs a program, follows a symlink out of the scanned folder, or makes a network request.
- subtext writes anywhere other than the `--output` path you gave it.

These are not vulnerabilities, but we want to hear about them as bugs:

- A way to hide text that subtext misses (a false negative). Please send a sample file.
- A finding on text that is not hidden or not an instruction (a false positive).
- A file an agent loads on its own that subtext treats as ordinary documentation.

## Known limits

[LIMITS.md](LIMITS.md) is the full, tested list. A way to hide text that is already on that page is a known limit, not a vulnerability. A way that is not on it is a bug we want to hear about.

In short:

- A clean scan is not proof. subtext checks for a fixed list of tricks and nothing else.
- The instruction check is a short English phrase list. It sets the severity of hidden text. It does not understand the text.
- Detection has not been measured against attacks found in the wild.
- Reports quote decoded hidden text as visible characters. That text was written by whoever hid it. Do not hand a report to an agent as trusted input.
- Only text files up to 1 MB are read: UTF-8, UTF-16 and UTF-32. Other files are counted as skipped.
