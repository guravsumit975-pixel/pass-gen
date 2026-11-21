import math
import string
import tkinter

import customtkinter as ctk

from password_generator import generate_password
from password_security import hash_password
from password_tester import assess_password


class PasswordGeneratorApp(ctk.CTk):
    """Provide the desktop interface for generation and password testing."""

    def __init__(self):
        """Set up the desktop window, state variables, and tool tabs."""
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title("Password Generator")
        self.geometry("640x840")
        self.minsize(580, 780)

        self.password_var = ctk.StringVar()
        self.length_var = ctk.IntVar(value=20)
        self.uppercase_var = ctk.BooleanVar(value=True)
        self.lowercase_var = ctk.BooleanVar(value=True)
        self.digits_var = ctk.BooleanVar(value=True)
        self.symbols_var = ctk.BooleanVar(value=True)
        self.exclude_ambiguous_var = ctk.BooleanVar(value=False)
        self.hash_output_var = ctk.BooleanVar(value=False)
        self.salt_output_var = ctk.BooleanVar(value=True)
        self.generated_secret = ""
        self._status_after_id = None

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self.main_frame = ctk.CTkFrame(self, corner_radius=18)
        self.main_frame.grid(row=0, column=0, padx=20, pady=20, sticky="nsew")
        self.main_frame.grid_columnconfigure(0, weight=1)
        self.main_frame.grid_rowconfigure(1, weight=1)

        self.create_title()
        self.tabs = ctk.CTkTabview(self.main_frame)
        self.tabs.grid(row=1, column=0, padx=18, pady=(4, 18), sticky="nsew")
        self.tabs.add("Generate")
        self.tabs.add("Test")
        self.generator_tab = self.tabs.tab("Generate")
        self.test_tab = self.tabs.tab("Test")
        self.generator_tab.grid_columnconfigure(0, weight=1)
        self.test_tab.grid_columnconfigure(0, weight=1)

        self.create_password_display()
        self.create_strength_indicator()
        self.create_length_slider()
        self.create_options()
        self.create_actions()
        self.create_password_tester()

        self.status_label = ctk.CTkLabel(
            self.generator_tab,
            text="",
            font=ctk.CTkFont(size=12),
            text_color="#A6ADB4",
        )
        self.status_label.grid(row=7, column=0, pady=(0, 14))
        self.generate_password()

    def create_title(self):
        """Build the desktop app's title and subtitle."""
        title_frame = ctk.CTkFrame(self.main_frame, fg_color="transparent")
        title_frame.grid(row=0, column=0, pady=(24, 8), sticky="ew")
        ctk.CTkLabel(
            title_frame,
            text="Password Generator",
            font=ctk.CTkFont(family="Segoe UI", size=28, weight="bold"),
        ).pack(pady=(0, 4))
        ctk.CTkLabel(
            title_frame,
            text="Create a password tuned to your rules.",
            font=ctk.CTkFont(family="Segoe UI", size=13),
            text_color="#A6ADB4",
        ).pack()

    def create_password_display(self):
        """Create the generated-password field and clipboard action."""
        display_frame = ctk.CTkFrame(self.generator_tab, fg_color="transparent")
        display_frame.grid(row=1, column=0, padx=28, pady=(18, 10), sticky="ew")
        display_frame.grid_columnconfigure(0, weight=1)
        self.password_entry = ctk.CTkEntry(
            display_frame,
            textvariable=self.password_var,
            font=ctk.CTkFont(family="Consolas", size=17),
            height=48,
            justify="center",
            state="readonly",
        )
        self.password_entry.grid(row=0, column=0, padx=(0, 10), sticky="ew")
        self.copy_button = ctk.CTkButton(
            display_frame,
            text="Copy",
            width=72,
            height=48,
            command=self.copy_password,
        )
        self.copy_button.grid(row=0, column=1)

    def create_strength_indicator(self):
        """Create the generated password's strength bar and label."""
        strength_frame = ctk.CTkFrame(self.generator_tab, fg_color="transparent")
        strength_frame.grid(row=2, column=0, padx=30, pady=(6, 12), sticky="ew")
        strength_frame.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(
            strength_frame,
            text="Estimated strength",
            font=ctk.CTkFont(size=13),
        ).grid(row=0, column=0, padx=(0, 12))
        self.strength_bar = ctk.CTkProgressBar(strength_frame, height=12)
        self.strength_bar.grid(row=0, column=1, sticky="ew")
        self.strength_bar.set(0)
        self.strength_text = ctk.CTkLabel(
            strength_frame,
            text="",
            width=130,
            font=ctk.CTkFont(size=13, weight="bold"),
        )
        self.strength_text.grid(row=0, column=2, padx=(12, 0))

    def create_length_slider(self):
        """Create the length slider and its numeric readout."""
        length_frame = ctk.CTkFrame(self.generator_tab, fg_color="transparent")
        length_frame.grid(row=3, column=0, padx=30, pady=14, sticky="ew")
        length_frame.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(
            length_frame,
            text="Length",
            font=ctk.CTkFont(size=15, weight="bold"),
        ).grid(row=0, column=0, padx=(0, 18))
        self.length_slider = ctk.CTkSlider(
            length_frame,
            from_=4,
            to=64,
            number_of_steps=60,
            command=self.update_length,
        )
        self.length_slider.grid(row=0, column=1, sticky="ew")
        self.length_slider.set(self.length_var.get())
        self.length_value = ctk.CTkLabel(
            length_frame,
            text="20",
            width=48,
            font=ctk.CTkFont(size=15, weight="bold"),
            text_color="#5DADE2",
        )
        self.length_value.grid(row=0, column=2, padx=(12, 0))

    def create_options(self):
        """Build character-group, ambiguity, hash, and salt controls."""
        options_frame = ctk.CTkFrame(self.generator_tab, corner_radius=12)
        options_frame.grid(row=4, column=0, padx=28, pady=14, sticky="ew")
        options_frame.grid_columnconfigure((0, 1), weight=1)
        ctk.CTkLabel(
            options_frame,
            text="Character options",
            font=ctk.CTkFont(size=15, weight="bold"),
        ).grid(row=0, column=0, columnspan=2, padx=18, pady=(16, 8), sticky="w")

        checkbox_options = (
            ("ABC  Uppercase", self.uppercase_var, 1, 0),
            ("abc  Lowercase", self.lowercase_var, 1, 1),
            ("123  Numbers", self.digits_var, 2, 0),
            ("!@#  Symbols", self.symbols_var, 2, 1),
        )
        for text, variable, row, column in checkbox_options:
            ctk.CTkCheckBox(
                options_frame,
                text=text,
                variable=variable,
                command=self.generate_password,
                font=ctk.CTkFont(size=13),
                checkbox_width=20,
                checkbox_height=20,
            ).grid(row=row, column=column, padx=18, pady=10, sticky="w")

        ctk.CTkCheckBox(
            options_frame,
            text="Exclude ambiguous characters (I, l, 1, O, 0)",
            variable=self.exclude_ambiguous_var,
            command=self.generate_password,
            font=ctk.CTkFont(size=13),
            checkbox_width=20,
            checkbox_height=20,
        ).grid(row=3, column=0, columnspan=2, padx=18, pady=(10, 18), sticky="w")

        ctk.CTkCheckBox(
            options_frame,
            text="Hash output with scrypt",
            variable=self.hash_output_var,
            command=self.update_output_mode,
            font=ctk.CTkFont(size=13),
            checkbox_width=20,
            checkbox_height=20,
        ).grid(row=4, column=0, columnspan=2, padx=18, pady=(6, 10), sticky="w")

        self.salt_checkbox = ctk.CTkCheckBox(
            options_frame,
            text="Use a random salt (recommended)",
            variable=self.salt_output_var,
            command=self.update_output_mode,
            font=ctk.CTkFont(size=13),
            checkbox_width=20,
            checkbox_height=20,
            state="disabled",
        )
        self.salt_checkbox.grid(row=5, column=0, columnspan=2, padx=18, pady=(6, 8), sticky="w")

        self.hash_note_label = ctk.CTkLabel(
            options_frame,
            text="Hash output is for storage/verification; most websites require the original password.",
            font=ctk.CTkFont(size=11),
            text_color="#A6ADB4",
            wraplength=470,
            justify="left",
        )
        self.hash_note_label.grid(row=6, column=0, columnspan=2, padx=18, pady=(0, 14), sticky="w")

    def create_actions(self):
        """Add the button that generates a fresh password."""
        self.generate_button = ctk.CTkButton(
            self.generator_tab,
            text="Generate new password",
            command=self.generate_password,
            height=46,
            font=ctk.CTkFont(size=15, weight="bold"),
        )
        self.generate_button.grid(row=5, column=0, padx=28, pady=(10, 12), sticky="ew")

    def create_password_tester(self):
        """Build the local password-testing input and assessment display."""
        ctk.CTkLabel(
            self.test_tab,
            text="Check password strength",
            font=ctk.CTkFont(size=18, weight="bold"),
        ).grid(row=0, column=0, padx=24, pady=(28, 6), sticky="w")
        ctk.CTkLabel(
            self.test_tab,
            text="Analysis runs on this device. Your password is not sent or saved.",
            font=ctk.CTkFont(size=12),
            text_color="#A6ADB4",
        ).grid(row=1, column=0, padx=24, pady=(0, 18), sticky="w")

        self.test_password_var = ctk.StringVar()
        self.password_visible = True
        input_frame = ctk.CTkFrame(self.test_tab, fg_color="transparent")
        input_frame.grid(row=2, column=0, padx=24, sticky="ew")
        input_frame.grid_columnconfigure(0, weight=1)
        self.test_password_entry = ctk.CTkEntry(
            input_frame,
            textvariable=self.test_password_var,
            placeholder_text="Enter a password to assess",
            show="",
            height=46,
            font=ctk.CTkFont(family="Consolas", size=15),
        )
        self.test_password_entry.grid(row=0, column=0, padx=(0, 10), sticky="ew")
        self.test_password_entry.bind("<Return>", self.analyze_entered_password)
        self.visibility_button = ctk.CTkButton(
            input_frame,
            text="Hide",
            width=72,
            height=46,
            command=self.toggle_password_visibility,
        )
        self.visibility_button.grid(row=0, column=1)

        action_frame = ctk.CTkFrame(self.test_tab, fg_color="transparent")
        action_frame.grid(row=3, column=0, padx=24, pady=14, sticky="ew")
        action_frame.grid_columnconfigure((0, 1), weight=1)
        ctk.CTkButton(
            action_frame,
            text="Analyze strength",
            height=42,
            command=self.analyze_entered_password,
        ).grid(row=0, column=0, padx=(0, 6), sticky="ew")
        ctk.CTkButton(
            action_frame,
            text="Clear",
            height=42,
            fg_color="transparent",
            border_width=1,
            command=self.clear_password_test,
        ).grid(row=0, column=1, padx=(6, 0), sticky="ew")

        result_frame = ctk.CTkFrame(self.test_tab, corner_radius=12)
        result_frame.grid(row=4, column=0, padx=24, pady=(12, 20), sticky="ew")
        result_frame.grid_columnconfigure(0, weight=1)
        self.test_strength_label = ctk.CTkLabel(
            result_frame,
            text="No assessment yet",
            font=ctk.CTkFont(size=17, weight="bold"),
        )
        self.test_strength_label.grid(row=0, column=0, padx=18, pady=(18, 8), sticky="w")
        self.test_strength_bar = ctk.CTkProgressBar(result_frame, height=12)
        self.test_strength_bar.grid(row=1, column=0, padx=18, pady=(0, 14), sticky="ew")
        self.test_strength_bar.set(0)
        self.test_crack_time_label = ctk.CTkLabel(
            result_frame,
            text="",
            font=ctk.CTkFont(size=12),
            text_color="#A6ADB4",
            anchor="w",
        )
        self.test_crack_time_label.grid(row=2, column=0, padx=18, pady=(0, 8), sticky="ew")
        self.test_feedback_label = ctk.CTkLabel(
            result_frame,
            text="",
            font=ctk.CTkFont(size=13),
            justify="left",
            anchor="w",
            wraplength=470,
        )
        self.test_feedback_label.grid(row=3, column=0, padx=18, pady=(0, 18), sticky="ew")

    def update_length(self, value):
        """Update the displayed length and regenerate after slider movement."""
        length = int(round(value))
        self.length_var.set(length)
        self.length_value.configure(text=str(length))
        self.generate_password()

    def selected_options(self):
        """Read the current generator settings into keyword arguments."""
        return {
            "length": self.length_var.get(),
            "uppercase": self.uppercase_var.get(),
            "lowercase": self.lowercase_var.get(),
            "digits": self.digits_var.get(),
            "symbols": self.symbols_var.get(),
            "exclude_ambiguous": self.exclude_ambiguous_var.get(),
        }

    def update_output_mode(self):
        """Enable salt controls and refresh the hash-output guidance."""
        hashing_enabled = self.hash_output_var.get()
        self.salt_checkbox.configure(state="normal" if hashing_enabled else "disabled")
        if hashing_enabled and not self.salt_output_var.get():
            self.hash_note_label.configure(
                text="Unsalted hashes are deterministic and easier to attack. Use a random salt when possible.",
                text_color="#E6A84A",
            )
        else:
            self.hash_note_label.configure(
                text="Hash output is for storage/verification; most websites require the original password.",
                text_color="#A6ADB4",
            )
        self.update_generated_output()

    def update_generated_output(self):
        """Show the generated secret or its selected scrypt encoding."""
        if not self.generated_secret:
            self.password_var.set("")
            return

        if self.hash_output_var.get():
            output = hash_password(
                self.generated_secret,
                use_salt=self.salt_output_var.get(),
            )
            self.password_entry.configure(font=ctk.CTkFont(family="Consolas", size=11))
        else:
            output = self.generated_secret
            self.password_entry.configure(font=ctk.CTkFont(family="Consolas", size=17))
        self.password_var.set(output)

    def toggle_password_visibility(self):
        """Toggle masking for the password entered in the Test tab."""
        self.password_visible = not self.password_visible
        self.test_password_entry.configure(show="" if self.password_visible else "*")
        self.visibility_button.configure(text="Hide" if self.password_visible else "Show")

    def analyze_entered_password(self, event=None):
        """Assess the typed password and display score, estimates, and tips."""
        try:
            assessment = assess_password(
                self.test_password_var.get(),
                generated_output=self.password_var.get(),
                generated_password=self.generated_secret,
            )
        except ValueError as error:
            self.test_strength_label.configure(text=str(error), text_color="#E6A84A")
            self.test_strength_bar.set(0)
            self.test_crack_time_label.configure(text="")
            self.test_feedback_label.configure(text="")
            return

        colors = ("#E76F6F", "#E76F6F", "#E6A84A", "#E6A84A", "#54CFA0")
        color = colors[assessment.score]
        self.test_strength_label.configure(
            text=f"{assessment.label} - {assessment.score}/4",
            text_color=color,
        )
        self.test_strength_bar.set(assessment.score / 4)
        self.test_strength_bar.configure(progress_color=color)
        self.test_crack_time_label.configure(
            text=(
                "Estimated time to crack (varies by attack):\n"
                f"Online, rate-limited (~100 guesses/hour): {assessment.online_throttled_crack_time}\n"
                f"Offline, slow hash (~10,000 guesses/second): {assessment.offline_slow_hash_crack_time}\n"
                f"Offline, fast hash (~10 billion guesses/second): {assessment.offline_fast_hash_crack_time}"
            )
        )
        feedback = []
        if assessment.warning:
            feedback.append(assessment.warning)
        feedback.extend(assessment.suggestions)
        self.test_feedback_label.configure(
            text="\n".join(feedback) if feedback else "No common patterns detected."
        )

    def clear_password_test(self):
        """Clear the tester input and reset its result fields."""
        self.test_password_var.set("")
        self.test_strength_label.configure(text="No assessment yet", text_color="#DCE3E8")
        self.test_strength_bar.set(0)
        self.test_crack_time_label.configure(text="")
        self.test_feedback_label.configure(text="")

    def generate_password(self):
        """Generate from current settings and refresh the output and strength."""
        options = self.selected_options()

        # Build the effective groups (mirroring generate_password logic) for entropy estimation
        groups = []
        if options["uppercase"]:
            groups.append(string.ascii_uppercase)
        if options["lowercase"]:
            groups.append(string.ascii_lowercase)
        if options["digits"]:
            groups.append(string.digits)
        if options["symbols"]:
            groups.append(string.punctuation)
        if options["exclude_ambiguous"]:
            groups = [
                "".join(character for character in group if character not in "Il1O0")
                for group in groups
            ]
            # Discard groups that became empty after filtering (mirrors generator behaviour)
            groups = [group for group in groups if group]

        if not groups:
            self.generated_secret = ""
            self.password_var.set("")
            self.copy_button.configure(state="disabled")
            self.strength_bar.set(0)
            self.strength_text.configure(text="Unavailable", text_color="#A6ADB4")
            self.status_label.configure(
                text="Select at least one character type.",
                text_color="#E78A8A",
            )
            return

        try:
            password = generate_password(**options)
        except ValueError as error:
            self.generated_secret = ""
            self.password_var.set("")
            self.copy_button.configure(state="disabled")
            self.strength_bar.set(0)
            self.strength_text.configure(text="Unavailable", text_color="#A6ADB4")
            self.status_label.configure(text=str(error), text_color="#E78A8A")
            return

        self.generated_secret = password
        self.update_generated_output()
        self.copy_button.configure(state="normal")
        self.status_label.configure(text="", text_color="#A6ADB4")
        self.update_strength(password, groups)

    def update_strength(self, password, groups):
        """Estimate entropy and map it to the three-level strength indicator."""
        alphabet_size = sum(len(group) for group in groups)
        estimated_bits = len(password) * math.log2(alphabet_size)
        if estimated_bits < 60:
            strength, color = "Weak", "#E76F6F"
        elif estimated_bits < 100:
            strength, color = "Medium", "#E6A84A"
        else:
            strength, color = "Strong", "#54CFA0"

        self.strength_bar.set(min(estimated_bits / 100, 1))
        self.strength_bar.configure(progress_color=color)
        self.strength_text.configure(
            text=f"{strength}  ~{int(estimated_bits)} bits",
            text_color=color,
        )

    def copy_password(self):
        """Copy the visible output to the clipboard and show a brief status."""
        password = self.password_var.get()
        if not password:
            return
        try:
            self.clipboard_clear()
            self.clipboard_append(password)
        except tkinter.TclError:
            self.status_label.configure(
                text="Could not access the clipboard.",
                text_color="#E78A8A",
            )
            return

        self.status_label.configure(
            text="Password copied to clipboard.",
            text_color="#70C58B",
        )
        # Cancel any existing clear-timer so a rapid double-click does not
        # cause the first timer to erase the second success message.
        if self._status_after_id is not None:
            self.after_cancel(self._status_after_id)
        self._status_after_id = self.after(
            1800, lambda: self.status_label.configure(text="")
        )


if __name__ == "__main__":
    app = PasswordGeneratorApp()
    app.mainloop()
