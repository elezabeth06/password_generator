#!/usr/bin/env python3
"""
secure_passgen.py
Simple, secure password generator with CLI.

Features:
- Choose length
- Choose which character sets to include (upper/lower/digits/specials)
- Option to avoid ambiguous chars (O0Il1 etc.)
- Ensures at least one character from each selected set appears
- Generate multiple passwords at once
- Optionally copy a single password to clipboard (requires pyperclip)
"""

from secrets import choice
import string
import argparse
import sys

AMBIGUOUS = set("O0Il1|`'\".,:;")  # customize as you like
DEFAULT_SPECIALS = "!@#$%^&*()-_=+[]{}<>?/\\~"

def build_charset(use_upper, use_lower, use_digits, use_specials, avoid_ambiguous, custom_specials=None):
    charset = []
    if use_upper:
        charset.append(string.ascii_uppercase)
    if use_lower:
        charset.append(string.ascii_lowercase)
    if use_digits:
        charset.append(string.digits)
    if use_specials:
        specials = custom_specials if custom_specials is not None else DEFAULT_SPECIALS
        charset.append(specials)
    # Combine and optionally filter ambiguous characters
    combined = "".join(charset)
    if avoid_ambiguous:
        combined = "".join(ch for ch in combined if ch not in AMBIGUOUS)
    if len(combined) == 0:
        raise ValueError("Character set is empty. Enable at least one character type.")
    return charset, combined

def generate_password(length=16, use_upper=True, use_lower=True, use_digits=True, use_specials=True,
                      avoid_ambiguous=False, custom_specials=None):
    # Build sets and combined string
    sets, combined = build_charset(use_upper, use_lower, use_digits, use_specials, avoid_ambiguous, custom_specials)

    if length < len(sets):
        raise ValueError(f"Length {length} is too short to include one of each selected set ({len(sets)} types).")

    # Guarantee at least one character from each selected set
    password_chars = [choice(s if not avoid_ambiguous else "".join(ch for ch in s if ch not in AMBIGUOUS)) for s in sets]

    # Fill remaining with secure random choices from combined
    remaining = length - len(password_chars)
    password_chars += [choice(combined) for _ in range(remaining)]

    # Shuffle securely (Fisher-Yates using secrets)
    for i in range(len(password_chars)-1, 0, -1):
        j = choice(range(i+1))
        password_chars[i], password_chars[j] = password_chars[j], password_chars[i]

    return "".join(password_chars)

def main():
    parser = argparse.ArgumentParser(description="Secure password generator")
    parser.add_argument("-n", "--number", type=int, default=1, help="Number of passwords to generate")
    parser.add_argument("-l", "--length", type=int, default=16, help="Length of each password")
    parser.add_argument("--no-upper", action="store_true", help="Exclude uppercase letters")
    parser.add_argument("--no-lower", action="store_true", help="Exclude lowercase letters")
    parser.add_argument("--no-digits", action="store_true", help="Exclude digits")
    parser.add_argument("--no-specials", action="store_true", help="Exclude special characters")
    parser.add_argument("--avoid-ambiguous", action="store_true", help="Avoid ambiguous characters (O,0,I,1,l, etc.)")
    parser.add_argument("--specials", type=str, help="Custom set of special characters to use")
    parser.add_argument("--copy", action="store_true", help="Copy the first password to clipboard (requires pyperclip)")
    args = parser.parse_args()

    try:
        for i in range(args.number):
            pw = generate_password(
                length=args.length,
                use_upper=not args.no_upper,
                use_lower=not args.no_lower,
                use_digits=not args.no_digits,
                use_specials=not args.no_specials,
                avoid_ambiguous=args.avoid_ambiguous,
                custom_specials=args.specials
            )
            print(pw)
            if i == 0 and args.copy:
                try:
                    import pyperclip
                    pyperclip.copy(pw)
                    print("(first password copied to clipboard)")
                except Exception as e:
                    print(f"(could not copy to clipboard: {e})", file=sys.stderr)
    except ValueError as ve:
        print("Error:", ve, file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
