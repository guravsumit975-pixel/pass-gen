import argparse
import secrets
import string


AMBIGUOUS_CHARACTERS = "Il1O0"
MAX_PASSWORD_LENGTH = 4096


def generate_password(
    length=20,
    uppercase=True,
    lowercase=True,
    digits=True,
    symbols=True,
    exclude_ambiguous=False,
):
    """Create a secure password containing every selected character group."""
    groups = []
    if uppercase:
        groups.append(string.ascii_uppercase)
    if lowercase:
        groups.append(string.ascii_lowercase)
    if digits:
        groups.append(string.digits)
    if symbols:
        groups.append(string.punctuation)

    if exclude_ambiguous:
        groups = [
            "".join(character for character in group if character not in AMBIGUOUS_CHARACTERS)
            for group in groups
        ]
        # Remove any groups that became empty after filtering ambiguous characters
        groups = [group for group in groups if group]

    if not groups:
        raise ValueError("Select at least one character group.")
    if length < len(groups):
        raise ValueError(f"Length must be at least {len(groups)} for the selected groups.")

    alphabet = "".join(groups)
    characters = [secrets.choice(group) for group in groups]
    characters.extend(secrets.choice(alphabet) for _ in range(length - len(characters)))
    secrets.SystemRandom().shuffle(characters)
    return "".join(characters)


def positive_integer(value):
    """Parse and validate positive CLI values within the supported maximum."""
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a positive integer")
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    if number > MAX_PASSWORD_LENGTH:
        raise argparse.ArgumentTypeError(
            f"length cannot exceed {MAX_PASSWORD_LENGTH} characters"
        )
    return number


def build_parser():
    """Define the command-line options for the standalone generator."""
    parser = argparse.ArgumentParser(
        description="Generate cryptographically secure passwords.",
        epilog="Example: python password_generator.py --length 24 --count 3 --exclude-ambiguous",
    )
    parser.add_argument("-l", "--length", type=positive_integer, default=20, help="password length (default: 20)")
    parser.add_argument("-c", "--count", type=positive_integer, default=1, help="number of passwords (default: 1)")
    parser.add_argument("--no-uppercase", action="store_true", help="exclude uppercase letters")
    parser.add_argument("--no-lowercase", action="store_true", help="exclude lowercase letters")
    parser.add_argument("--no-digits", action="store_true", help="exclude digits")
    parser.add_argument("--no-symbols", action="store_true", help="exclude symbols")
    parser.add_argument("--exclude-ambiguous", action="store_true", help="exclude I, l, 1, O, and 0")
    return parser


def main():
    """Parse command-line arguments and print the requested passwords."""
    parser = build_parser()
    args = parser.parse_args()
    options = {
        "length": args.length,
        "uppercase": not args.no_uppercase,
        "lowercase": not args.no_lowercase,
        "digits": not args.no_digits,
        "symbols": not args.no_symbols,
        "exclude_ambiguous": args.exclude_ambiguous,
    }

    try:
        passwords = [generate_password(**options) for _ in range(args.count)]
    except ValueError as error:
        parser.error(str(error))

    print("\n".join(passwords))


if __name__ == "__main__":
    main()