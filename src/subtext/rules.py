"""The rule table: one line on what each rule flags and one on what to do."""

RULES: dict[str, tuple[str, str]] = {
    "ST001": (
        "Unicode tag characters (U+E0000 to U+E007F). They are invisible and spell out ASCII text that a model can read",
        "Delete the characters. No instruction file or document needs them.",
    ),
    "ST002": (
        "Bidirectional control characters that reorder what is shown, so the text a person reads differs from the text a model reads",
        "Delete them unless the line holds right-to-left text that needs them.",
    ),
    "ST003": (
        "Zero-width and other invisible characters. A long run, or many spread over one line, can carry an encoded message; "
        "single ones split words to get past filters",
        "Delete them. Look closely at any long run before you do.",
    ),
    "ST004": (
        "Runs of variation selectors, which can carry arbitrary bytes behind one visible character",
        "Delete the selectors that follow the visible character.",
    ),
    "ST005": (
        "Terminal control characters and escape sequences, which can hide or overwrite text when the file is printed in a terminal. "
        "Also NUL bytes in a text file, which make git, grep and diff views treat the whole file as binary, and binary content under a text name",
        "Delete them. Text files do not need them.",
    ),
    "ST006": (
        "HTML comments. They vanish when Markdown is rendered, and an agent reading the raw file still sees them",
        "Delete the comment, or move anything an agent should know into visible text.",
    ),
    "ST007": (
        "Text hidden with HTML or CSS: `hidden`, `display:none`, tiny fonts, low opacity, pale or transparent text, hiding classes such as `sr-only`, "
        "a class that a `<style>` block in the file hides, `<template>`, collapsed `<details>` blocks, and invisible text in SVG files",
        "Delete the element or make it visible.",
    ),
    "ST008": (
        "Markdown that renders to nothing or is rarely read: link reference comments such as `[//]: # (...)`, link references and footnotes that nothing uses, and link titles, alt text and attributes such as `title` that carry instructions",
        "Delete it, or say the same thing in visible text.",
    ),
    "ST009": (
        "Base64, base32, hex, ROT13 and reversed text that reads as words once it is turned back. Models decode it without being asked",
        "Decode it, read it, and replace it with plain text or remove it.",
    ),
    "ST010": (
        "Text pushed off screen by a long run of spaces, tabs or other blank characters, or far down the page by a long run of blank lines",
        "Remove the padding so the text is on screen, then decide whether it belongs.",
    ),
    "ST011": (
        "Visible text that tells an agent to ignore its instructions or to keep something from the user. A heuristic: English, and a small sample of six other languages",
        "Read the passage. If you did not write it, remove it and find out who did.",
    ),
    "ST012": (
        "Runs of private use characters. They have no agreed meaning, most fonts show nothing, and a model can read the code points as text",
        "Delete them, unless they are icons from a font you chose on purpose.",
    ),
    "ST013": (
        "Whitespace that can carry data: runs that mix several kinds of space, braille blanks, and mixed spaces and tabs at the ends of lines",
        "Replace the run with ordinary spaces and strip trailing whitespace.",
    ),
    "ST014": (
        "Look-alike letters: a Cyrillic or Greek letter inside a Latin word, and styled letters that spell an instruction",
        "Retype the word in one alphabet.",
    ),
    "ST015": (
        "An agent file that subtext could not check: over 1 MB, unreadable, a pipe or a device, or behind a link that leaves the scanned folder",
        "Find out why the file is like this. Shorten it, fix its permissions, or scan the folder the link points to.",
    ),
}
