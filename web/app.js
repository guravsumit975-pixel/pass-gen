(() => {
  "use strict";

  // Shared character sets and current generated-secret state.
  const ambiguousCharacters = "Il1O0";
  const punctuation = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
  const state = { generatedSecret: "", outputVersion: 0 };
  // Resolve an interface element by its unique HTML ID.
  const byId = (id) => document.getElementById(id);

  // Cache the page controls so event handlers use the same elements.
  const controls = {
    output: byId("generated-output"),
    generateStatus: byId("generate-status"),
    generateButton: byId("generate-button"),
    copyButton: byId("copy-button"),
    lengthSlider: byId("length-slider"),
    lengthOutput: byId("length-output"),
    generatedMeter: byId("generated-meter"),
    generatedStrength: byId("generated-strength"),
    generatedEntropy: byId("generated-entropy"),
    hashOutput: byId("hash-output"),
    useSalt: byId("use-salt"),
    saltOption: byId("salt-option"),
    hashNote: byId("hash-note"),
    testPassword: byId("test-password"),
    testStrength: byId("test-strength"),
    testScore: byId("test-score"),
    testMeter: byId("test-meter"),
    testWarning: byId("test-warning"),
    testSuggestions: byId("test-suggestions"),
    estimates: byId("estimate-list"),
    onlineEstimate: byId("online-estimate"),
    slowEstimate: byId("slow-estimate"),
    fastEstimate: byId("fast-estimate"),
    libraryStatus: byId("library-status"),
  };

  // Draw unbiased cryptographic random integers for character selection.
  function randomIndex(limit) {
    const range = 0x100000000;
    const ceiling = Math.floor(range / limit) * limit;
    const value = new Uint32Array(1);
    do {
      crypto.getRandomValues(value);
    } while (value[0] >= ceiling);
    return value[0] % limit;
  }

  // Build the enabled character groups, applying ambiguity filtering.
  function selectedGroups() {
    const groups = [];
    if (byId("include-uppercase").checked) groups.push("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    if (byId("include-lowercase").checked) groups.push("abcdefghijklmnopqrstuvwxyz");
    if (byId("include-digits").checked) groups.push("0123456789");
    if (byId("include-symbols").checked) groups.push(punctuation);
    if (byId("exclude-ambiguous").checked) {
      return groups
        .map((group) => [...group].filter((character) => !ambiguousCharacters.includes(character)).join(""))
        .filter(Boolean);
    }
    return groups;
  }

  // Guarantee one character per selected group, then securely shuffle.
  function createPassword(length, groups) {
    if (!groups.length) throw new Error("Select at least one character group.");
    if (length < groups.length) throw new Error(`Length must be at least ${groups.length} for the selected groups.`);

    const alphabet = groups.join("");
    const characters = groups.map((group) => group[randomIndex(group.length)]);
    while (characters.length < length) characters.push(alphabet[randomIndex(alphabet.length)]);
    for (let index = characters.length - 1; index > 0; index -= 1) {
      const swapIndex = randomIndex(index + 1);
      [characters[index], characters[swapIndex]] = [characters[swapIndex], characters[index]];
    }
    return characters.join("");
  }

  // Keep strength text and meter colors synchronized.
  function setStrength(level, meter, label) {
    meter.dataset.level = level;
    label.dataset.level = level;
  }

  // Estimate the generated secret's entropy and apply the shared scale.
  function updateGeneratedStrength(password, groups) {
    const alphabetSize = groups.reduce((total, group) => total + group.length, 0);
    const estimatedBits = Math.floor(password.length * Math.log2(alphabetSize));
    const level = estimatedBits < 60 ? "weak" : estimatedBits < 100 ? "medium" : "strong";
    const label = level[0].toUpperCase() + level.slice(1);
    controls.generatedMeter.value = Math.min(estimatedBits, 100);
    controls.generatedStrength.textContent = label;
    controls.generatedEntropy.textContent = `~${estimatedBits} bits`;
    setStrength(level, controls.generatedMeter, controls.generatedStrength);
  }

  // Render the generated secret, optionally hashing it locally with scrypt.
  async function formatGeneratedOutput() {
    const version = ++state.outputVersion;
    if (!state.generatedSecret) {
      controls.output.value = "";
      controls.copyButton.disabled = true;
      return;
    }

    if (!controls.hashOutput.checked) {
      controls.output.value = state.generatedSecret;
      controls.output.classList.remove("is-hash");
      controls.copyButton.disabled = false;
      return;
    }

    if (!window.hashwasm || typeof window.hashwasm.scrypt !== "function") {
      controls.output.value = "Hash library unavailable. Check your internet connection and reload.";
      controls.output.classList.remove("is-hash");
      controls.copyButton.disabled = true;
      return;
    }

    controls.output.value = "Hashing in this browser…";
    controls.output.classList.add("is-hash");
    controls.copyButton.disabled = true;
    try {
      const salt = controls.useSalt.checked ? crypto.getRandomValues(new Uint8Array(16)) : new Uint8Array(0);
      const digest = await window.hashwasm.scrypt({
        password: state.generatedSecret,
        salt,
        costFactor: 2 ** 14,
        blockSize: 8,
        parallelism: 5,
        hashLength: 32,
        outputType: "hex",
      });
      if (version !== state.outputVersion) return;
      const saltText = salt.length ? Array.from(salt, (byte) => byte.toString(16).padStart(2, "0")).join("") : "-";
      controls.output.value = `scrypt$n=16384,r=8,p=5$${saltText}$${digest}`;
      controls.copyButton.disabled = false;
    } catch (error) {
      if (version !== state.outputVersion) return;
      controls.output.value = "Hashing failed in this browser. Try a current browser and reload.";
      controls.copyButton.disabled = true;
    }
  }

  // Generate a new password from the current slider and checkbox values.
  async function generate() {
    const groups = selectedGroups();
    const length = Number(controls.lengthSlider.value);
    controls.lengthOutput.value = String(length);
    if (!groups.length) {
      state.generatedSecret = "";
      controls.generateStatus.textContent = "Select at least one character group.";
      controls.generatedStrength.textContent = "Unavailable";
      controls.generatedEntropy.textContent = "";
      controls.generatedMeter.value = 0;
      controls.copyButton.disabled = true;
      await formatGeneratedOutput();
      return;
    }

    try {
      state.generatedSecret = createPassword(length, groups);
      controls.generateStatus.textContent = "";
      updateGeneratedStrength(state.generatedSecret, groups);
      await formatGeneratedOutput();
    } catch (error) {
      state.generatedSecret = "";
      controls.generateStatus.textContent = error.message;
      controls.generatedStrength.textContent = "Unavailable";
      controls.generatedEntropy.textContent = "";
      controls.generatedMeter.value = 0;
      controls.copyButton.disabled = true;
      await formatGeneratedOutput();
    }
  }

  // Toggle salt availability and explain the selected hashing mode.
  function updateHashOptions() {
    const enabled = controls.hashOutput.checked;
    controls.useSalt.disabled = !enabled;
    controls.saltOption.classList.toggle("is-disabled", !enabled);
    if (enabled && !controls.useSalt.checked) {
      controls.hashNote.textContent = "Unsalted output is deterministic and easier to attack. Use a random salt when possible.";
      controls.hashNote.dataset.level = "warning";
    } else {
      controls.hashNote.textContent = "Hash output is for storage and verification; most websites require the original password.";
      controls.hashNote.dataset.level = "";
    }
    void formatGeneratedOutput();
  }

  // Insert analyzer feedback as text nodes rather than interpreting HTML.
  function formatFeedback(result) {
    controls.testWarning.textContent = result.feedback.warning || "";
    controls.testSuggestions.replaceChildren();
    for (const suggestion of result.feedback.suggestions) {
      const item = document.createElement("li");
      item.textContent = suggestion;
      controls.testSuggestions.append(item);
    }
  }

  function resetAssessment(message, warning = "") {
    controls.testStrength.textContent = message;
    controls.testScore.textContent = "";
    controls.testMeter.value = 0;
    controls.testWarning.textContent = warning;
    controls.testSuggestions.replaceChildren();
    controls.estimates.hidden = true;
    setStrength("none", controls.testMeter, controls.testStrength);
  }

  // Assess typed input locally and refresh the strength and crack-time UI.
  function assessTypedPassword() {
    let password = controls.testPassword.value;
    if (!password) {
      resetAssessment("Enter a password");
      return;
    }

    const encoded = password.trim();
    if (/^scrypt\$n=\d+,r=\d+,p=\d+\$(?:-|[0-9a-f]{32})\$[0-9a-f]{64}$/i.test(encoded)) {
      if (encoded !== controls.output.value || !state.generatedSecret) {
        resetAssessment("Original password required", "Enter the original password to assess this hash.");
        return;
      }
      password = state.generatedSecret;
    }

    const maxAnalysisLength = 100;
    if (password.length > 2 * maxAnalysisLength || Array.from(password).length > maxAnalysisLength) {
      resetAssessment("Password too long", `Enter a password of up to ${maxAnalysisLength} characters.`);
      return;
    }

    if (typeof window.zxcvbn !== "function") {
      resetAssessment("Strength library unavailable", "Reload the page to load the local analyzer.");
      return;
    }

    const result = window.zxcvbn(password);
    const level = result.score <= 1 ? "weak" : result.score <= 3 ? "medium" : "strong";
    const label = level[0].toUpperCase() + level.slice(1);
    controls.testStrength.textContent = label;
    controls.testScore.textContent = `${result.score}/4`;
    controls.testMeter.value = result.score;
    setStrength(level, controls.testMeter, controls.testStrength);
    formatFeedback(result);
    controls.onlineEstimate.textContent = result.crack_times_display.online_throttling_100_per_hour;
    controls.slowEstimate.textContent = result.crack_times_display.offline_slow_hashing_1e4_per_second;
    controls.fastEstimate.textContent = result.crack_times_display.offline_fast_hashing_1e10_per_second;
    controls.estimates.hidden = false;
  }

  // Copy the generated output, using selection as a clipboard fallback.
  async function copyOutput() {
    if (!controls.output.value || controls.copyButton.disabled) return;
    try {
      await navigator.clipboard.writeText(controls.output.value);
    } catch (error) {
      controls.output.focus();
      controls.output.select();
      document.execCommand("copy");
    }
    controls.copyButton.textContent = "Copied";
    window.setTimeout(() => { controls.copyButton.textContent = "Copy"; }, 1400);
  }

  // Switch visible panels and keep the tab accessibility state in sync.
  function switchTab(tabName) {
    const generateActive = tabName === "generate";
    byId("generate-tab").classList.toggle("is-active", generateActive);
    byId("generate-tab").setAttribute("aria-selected", String(generateActive));
    byId("test-tab").classList.toggle("is-active", !generateActive);
    byId("test-tab").setAttribute("aria-selected", String(!generateActive));
    byId("generate-panel").hidden = !generateActive;
    byId("test-panel").hidden = generateActive;
    if (!generateActive) controls.testPassword.focus();
  }

  // Connect controls to the client-side generator and tester actions.
  byId("generate-tab").addEventListener("click", () => switchTab("generate"));
  byId("test-tab").addEventListener("click", () => switchTab("test"));
  controls.generateButton.addEventListener("click", () => { void generate(); });
  controls.copyButton.addEventListener("click", () => { void copyOutput(); });
  controls.lengthSlider.addEventListener("input", () => { void generate(); });
  for (const id of ["include-uppercase", "include-lowercase", "include-digits", "include-symbols", "exclude-ambiguous"]) {
    byId(id).addEventListener("change", () => { void generate(); });
  }
  controls.hashOutput.addEventListener("change", updateHashOptions);
  controls.useSalt.addEventListener("change", updateHashOptions);
  controls.testPassword.addEventListener("input", assessTypedPassword);
  byId("toggle-visibility").addEventListener("click", (event) => {
    const input = controls.testPassword;
    const visible = input.type === "text";
    input.type = visible ? "password" : "text";
    event.currentTarget.textContent = visible ? "Show" : "Hide";
    event.currentTarget.setAttribute("aria-pressed", String(!visible));
  });
  byId("clear-test").addEventListener("click", () => {
    controls.testPassword.value = "";
    assessTypedPassword();
    controls.testPassword.focus();
  });

  controls.libraryStatus.textContent = "";
  void generate();
})();
