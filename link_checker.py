# link_checker.py
# Simple Suspicious Link Checker
# Looks at a web link (URL) and warns if it has signs of being a phishing link.
# It only looks at the text of the link - it never opens the website.

import re
import sys

WORDS_FILE = "suspicious_words.txt"
LONG_LINK = 75


def load_words(file_name):
    # read the suspicious words, one per line
    try:
        with open(file_name, "r") as f:
            return [line.strip().lower() for line in f if line.strip()]
    except FileNotFoundError:
        print("Error: the file", file_name, "is missing.")
        print("The checker can't work without it, so it will close now.")
        sys.exit(1)


def link_is_ok_to_check(link):
    # simple checks on what the user typed
    if link == "":
        print("Please type a link first.")
        return False
    if " " in link or "." not in link:
        print("That doesn't look like a web link. Try again.")
        return False
    return True


def check_link(link, words):
    warnings = []
    link_lower = link.lower()

    if not link_lower.startswith("https://"):
        warnings.append("Not using https (no padlock)")
    if "@" in link:
        warnings.append("Has an @ sign - the real address could be hidden")
    if re.search(r"//\d+\.\d+\.\d+\.\d+", link):
        warnings.append("Uses numbers (an IP address) instead of a website name")
    if len(link) > LONG_LINK:
        warnings.append("Very long link")
    if link_lower.count(".") > 3 or link_lower.count("-") > 2:
        warnings.append("Lots of dots or dashes - could be a fake look-alike address")

    for word in words:
        if word in link_lower:
            warnings.append("Contains the word '" + word + "'")

    return warnings


def give_result(warnings):
    if len(warnings) == 0:
        return "LOOKS OK"
    elif len(warnings) <= 2:
        return "BE CAREFUL"
    else:
        return "LIKELY PHISHING"


def main():
    print("--- Suspicious Link Checker ---")
    words = load_words(WORDS_FILE)

    while True:
        link = input("\nPaste a link (or type q to quit): ").strip()
        if link.lower() == "q":
            print("Bye!")
            break
        if not link_is_ok_to_check(link):
            continue

        warnings = check_link(link, words)
        print("Result:", give_result(warnings))
        for w in warnings:
            print("  *", w)


main()
