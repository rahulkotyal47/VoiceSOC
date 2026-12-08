const listen = document.getElementById("listen");
const installVoice = document.getElementById("install-voice");
const confirmVoice = document.getElementById("confirm-voice");
const voiceStatus = document.getElementById("voice-status");
const speechOptions = { langs: ["en-US"], processLocally: true };
const voiceCommands = new Map([
  ["show local listeners", "refresh-local"],
  ["try sample inventory", "demo"],
  ["summarize results", "summarize"],
  ["show the top five risks", "top-five"],
  ["show the top 5 risks", "top-five"],
  ["show listeners bound to all interfaces", "all-interfaces"],
]);
const Speech = window.SpeechRecognition || window.webkitSpeechRecognition;
let pendingVoiceAction;

function clearVoiceAction() {
  pendingVoiceAction = undefined;
  confirmVoice.hidden = true;
}

if (!Speech || !("processLocally" in Speech.prototype) || typeof Speech.available !== "function") {
  listen.disabled = true;
  voiceStatus.textContent = "On-device recognition is unavailable in this browser. Use the dashboard buttons.";
} else {
  listen.addEventListener("click", async () => {
    clearVoiceAction();
    installVoice.hidden = true;
    listen.disabled = true;
    voiceStatus.textContent = "Checking on-device voice availability…";
    try {
      const availability = await Speech.available(speechOptions);
      if (availability === "available") {
        startRecognition();
        return;
      }

      if (["downloadable", "downloading"].includes(availability) && typeof Speech.install === "function") {
        installVoice.hidden = false;
        voiceStatus.textContent = "Install the English (US) voice pack to use the microphone.";
      } else {
        voiceStatus.textContent = "On-device English recognition is unavailable. Use the dashboard buttons.";
      }
    } catch {
      voiceStatus.textContent = "Could not start on-device recognition. Check browser microphone settings.";
    }
    listen.disabled = false;
  });
}

function startRecognition() {
  const recognition = new Speech();
  recognition.lang = "en-US";
  recognition.processLocally = true;
  recognition.interimResults = false;
  recognition.continuous = false;
  const timer = setTimeout(() => recognition.abort(), 12000);

  recognition.onstart = () => {
    voiceStatus.textContent = "Listening…";
  };
  recognition.onresult = (event) => {
    const transcript = event.results[event.resultIndex][0].transcript.trim();
    const command = transcript.toLowerCase().replace(/[.!?]+$/, "").replace(/\s+/g, " ");
    pendingVoiceAction = voiceCommands.get(command);
    confirmVoice.hidden = !pendingVoiceAction;
    voiceStatus.textContent = pendingVoiceAction
      ? "Heard “" + transcript + "”. Confirm to continue."
      : "Heard “" + transcript + "”. Say one of the commands listed above.";
  };
  recognition.onerror = (event) => {
    clearVoiceAction();
    const errors = {
      "not-allowed": "Microphone permission was denied.",
      "audio-capture": "The browser could not access a microphone.",
      "aborted": "Listening stopped. Select Start listening to try again.",
      "no-speech": "No speech was detected.",
    };
    voiceStatus.textContent = errors[event.error] || "On-device recognition could not complete.";
  };
  recognition.onend = () => {
    clearTimeout(timer);
    listen.disabled = false;
    if (voiceStatus.textContent === "Listening…") {
      voiceStatus.textContent = "No command was recognized.";
    }
  };
  try {
    recognition.start();
  } catch (error) {
    clearTimeout(timer);
    throw error;
  }
}

installVoice.addEventListener("click", async () => {
  installVoice.disabled = true;
  listen.disabled = true;
  voiceStatus.textContent = "Installing the English (US) voice pack…";
  try {
    const installed = await Speech.install(speechOptions);
    installVoice.hidden = installed;
    voiceStatus.textContent = installed
      ? "Voice pack ready. Select Start listening."
      : "The voice pack could not be installed.";
  } catch {
    voiceStatus.textContent = "The browser could not install the voice pack.";
  } finally {
    installVoice.disabled = false;
    listen.disabled = false;
  }
});

confirmVoice.addEventListener("click", () => {
  if (!pendingVoiceAction) return;
  const action = document.getElementById(pendingVoiceAction);
  if (action.disabled) {
    voiceStatus.textContent = "Wait for the current inventory to finish, then confirm again.";
    return;
  }
  clearVoiceAction();
  voiceStatus.textContent = "Voice command confirmed.";
  action.click();
});
