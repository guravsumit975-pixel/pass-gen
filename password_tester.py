import re
from dataclasses import dataclass

from zxcvbn import zxcvbn


STRENGTH_LABELS = ("Weak", "Weak", "Medium", "Medium", "Strong")
MAX_ANALYSIS_LENGTH = 100
SCRYPT_OUTPUT = re.compile(r"scrypt\$n=\d+,r=\d+,p=\d+\$(?:-|[0-9a-fA-F]{32})\$[0-9a-fA-F]{64}")


@dataclass(frozen=True)
class PasswordAssessment:
    """Hold a password score, crack-time estimates, and feedback."""

    score: int
    label: str
    online_throttled_crack_time: str
    offline_slow_hash_crack_time: str
    offline_fast_hash_crack_time: str
    warning: str
    suggestions: tuple[str, ...]


def assess_password(
    password: str, *, generated_output: str = "", generated_password: str = ""
) -> PasswordAssessment:
    """Estimate password guessability with zxcvbn without storing the input."""
    if not password:
        raise ValueError("Enter a password to assess.")
    encoded = password.strip()
    if SCRYPT_OUTPUT.fullmatch(encoded):
        if encoded != generated_output or not generated_password:
            raise ValueError("Enter the original password to assess this hash.")
        password = generated_password

    if len(password) > MAX_ANALYSIS_LENGTH:
        raise ValueError(f"Enter a password of up to {MAX_ANALYSIS_LENGTH} characters.")

    result = zxcvbn(password, max_length=MAX_ANALYSIS_LENGTH)
    feedback = result["feedback"]
    score = result["score"]
    return PasswordAssessment(
        score=score,
        label=STRENGTH_LABELS[score],
        online_throttled_crack_time=result["crack_times_display"]["online_throttling_100_per_hour"],
        offline_slow_hash_crack_time=result["crack_times_display"]["offline_slow_hashing_1e4_per_second"],
        offline_fast_hash_crack_time=result["crack_times_display"]["offline_fast_hashing_1e10_per_second"],
        warning=feedback.get("warning") or "",
        suggestions=tuple(feedback["suggestions"]),
    )
