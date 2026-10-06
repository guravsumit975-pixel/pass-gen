from dataclasses import dataclass

from zxcvbn import zxcvbn


STRENGTH_LABELS = ("Weak", "Weak", "Medium", "Medium", "Strong")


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


def assess_password(password: str) -> PasswordAssessment:
    """Estimate password guessability with zxcvbn without storing the input."""
    if not password:
        raise ValueError("Enter a password to assess.")

    result = zxcvbn(password)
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