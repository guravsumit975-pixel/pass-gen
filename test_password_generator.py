import string
import unittest

from password_generator import generate_password, MAX_PASSWORD_LENGTH
from password_security import hash_password, verify_password
from password_tester import assess_password


class GeneratePasswordTests(unittest.TestCase):
    """Check password generation rules and boundary conditions."""

    def test_default_password_has_expected_length_and_all_groups(self):
        """Default generation returns the requested length and every group."""
        password = generate_password()

        self.assertEqual(len(password), 20)
        self.assertTrue(any(character in string.ascii_uppercase for character in password))
        self.assertTrue(any(character in string.ascii_lowercase for character in password))
        self.assertTrue(any(character in string.digits for character in password))
        self.assertTrue(any(character in string.punctuation for character in password))

    def test_excluding_groups_and_ambiguous_characters(self):
        """Disabled groups and ambiguous characters are absent from output."""
        password = generate_password(
            length=30,
            uppercase=False,
            symbols=False,
            exclude_ambiguous=True,
        )

        self.assertEqual(len(password), 30)
        self.assertTrue(all(character in string.ascii_lowercase + "23456789" for character in password))

    def test_length_must_fit_selected_groups(self):
        """Reject a requested length too short for required groups."""
        with self.assertRaises(ValueError):
            generate_password(length=2)

    def test_at_least_one_group_is_required(self):
        """Reject generation when all character groups are disabled."""
        with self.assertRaises(ValueError):
            generate_password(uppercase=False, lowercase=False, digits=False, symbols=False)

    def test_no_ambiguous_characters_in_output(self):
        """Generated password must not contain any of the ambiguous characters when excluded."""
        password = generate_password(length=50, exclude_ambiguous=True)
        for character in password:
            self.assertNotIn(character, "Il1O0", msg=f"Ambiguous character {character!r} found")

    def test_max_length_is_respected(self):
        """generate_password should work at the maximum sane length."""
        password = generate_password(length=MAX_PASSWORD_LENGTH)
        self.assertEqual(len(password), MAX_PASSWORD_LENGTH)

    def test_single_group_digits_only(self):
        """Single group: only digits, no ambiguous, should only contain non-ambiguous digits."""
        password = generate_password(
            length=20,
            uppercase=False,
            lowercase=False,
            digits=True,
            symbols=False,
            exclude_ambiguous=True,
        )
        valid_chars = set("23456789")
        self.assertTrue(all(c in valid_chars for c in password))


class AssessPasswordTests(unittest.TestCase):
    """Check strength labels, feedback, and crack-time estimates."""

    def test_common_password_gets_low_score_and_feedback(self):
        """Common passwords receive a weak score and useful feedback."""
        assessment = assess_password("password123")

        self.assertEqual(assessment.score, 0)
        self.assertEqual(assessment.label, "Weak")
        self.assertTrue(assessment.warning)
        self.assertTrue(assessment.suggestions)

    def test_medium_password_gets_medium_label(self):
        """A representative score-three password maps to Medium."""
        assessment = assess_password("tempPass90210!")

        self.assertEqual(assessment.score, 3)
        self.assertEqual(assessment.label, "Medium")

    def test_mixed_long_password_gets_high_score(self):
        """Long uncommon passwords receive a strong score and estimates."""
        assessment = assess_password("Tide7!Maple-Quartz")

        self.assertEqual(assessment.score, 4)
        self.assertEqual(assessment.label, "Strong")
        self.assertTrue(assessment.online_throttled_crack_time)
        self.assertTrue(assessment.offline_slow_hash_crack_time)
        self.assertTrue(assessment.offline_fast_hash_crack_time)

    def test_empty_password_is_rejected(self):
        """Reject an empty value instead of returning a misleading score."""
        with self.assertRaises(ValueError):
            assess_password("")

    def test_analysis_length_boundary(self):
        """Analyze the full supported input and reject longer passwords."""
        password = "a" * 100
        self.assertEqual(assess_password(password).label, "Weak")
        with self.assertRaisesRegex(ValueError, "up to 100 characters"):
            assess_password(password + "a")

    def test_current_generated_hash_is_assessed_using_original_password(self):
        password = "password123"
        for use_salt in (True, False):
            with self.subTest(use_salt=use_salt):
                output = hash_password(password, use_salt=use_salt)
                self.assertEqual(
                    assess_password(output, generated_output=output, generated_password=password),
                    assess_password(password),
                )
                with self.assertRaisesRegex(ValueError, "original password"):
                    assess_password(output, generated_output="different", generated_password=password)


class PasswordHashTests(unittest.TestCase):
    """Check scrypt encoding, salt behavior, and password verification."""

    def test_salted_hashes_verify_and_use_different_salts(self):
        """Salted hashes differ while each still verifies its source password."""
        first_hash = hash_password("example password")
        second_hash = hash_password("example password")

        self.assertNotEqual(first_hash, second_hash)
        self.assertTrue(verify_password("example password", first_hash))
        self.assertFalse(verify_password("different password", first_hash))

    def test_hash_without_salt_is_deterministic(self):
        """Unsalted mode is deterministic and remains verifiable."""
        first_hash = hash_password("example password", use_salt=False)
        second_hash = hash_password("example password", use_salt=False)

        self.assertEqual(first_hash, second_hash)
        self.assertTrue(verify_password("example password", first_hash))

    def test_malformed_hash_does_not_verify(self):
        """Reject an encoded value that does not match the hash format."""
        self.assertFalse(verify_password("example password", "not-a-hash"))

    def test_hash_with_extra_segments_does_not_verify(self):
        """Reject malformed hashes and values with unexpected extra fields."""
        self.assertFalse(verify_password("example password", "scrypt$a$b$c$extra"))

    def test_empty_password_cannot_be_hashed(self):
        """Reject empty input when creating a stored password hash."""
        with self.assertRaises(ValueError):
            hash_password("")

    def test_empty_password_does_not_verify(self):
        """Return false for empty verification input without raising."""
        valid_hash = hash_password("example password")
        self.assertFalse(verify_password("", valid_hash))

    def test_wrong_password_does_not_verify(self):
        """Reject a password that does not match the encoded hash."""
        valid_hash = hash_password("correct password")
        self.assertFalse(verify_password("wrong password", valid_hash))


if __name__ == "__main__":
    unittest.main()
