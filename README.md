# VoiceSOC

VoiceSOC is a local Flask dashboard that uses a Random Forest classifier to rank network service exposure. Try the bundled sample, analyze a JSON inventory, or inspect current network sockets on the computer running VoiceSOC.

## Run locally

Tested with Python 3.12. Create a virtual environment and install the requirements.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

Open [the local dashboard](http://127.0.0.1:5000/) and choose **Try sample inventory**. To analyze your own inventory, select a JSON file containing an array of records like this.

```json
[
  {"port": 22, "protocol": "tcp", "service": "ssh", "version": "OpenSSH 9.9", "encrypted": "yes"}
]
```

Each record requires an integer port from 1 to 65535, a protocol of `tcp` or `udp`, a service name, and an encryption status of `yes`, `no`, or `unknown`. The version field is optional. Submit between 1 and 1,000 records and keep the file within 256 KB. The model treats unknown encryption as unconfirmed. The table displays a risk class, a ranking score, and the model's probability for its selected class.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/health` | Check that Flask is running |
| GET | `/api/risk/demo` | Rank the sample inventory |
| POST | `/api/risk` | Rank a JSON inventory |
| GET | `/api/local/endpoints` | Read the current OS socket inventory over loopback |

## Local listeners and voice commands

**Refresh local listeners** reads listening TCP sockets and unconnected UDP bindings from the local OS. It shows address, port, protocol and binding scope. It makes no connections to those sockets. A port number alone gives no reliable evidence of the software, encryption or reachability. Visibility depends on the operating system and account permissions.

**Start listening** uses a compatible browser's on-device English (US) speech recognition. Allow microphone access when prompted. If prompted for the language pack, select **Install English voice pack**, then retry. Say **show local listeners** or **try sample inventory**. Verify the displayed transcript and select **Run voice command**. The browser's local speech engine processes the audio. Both actions are available through the dashboard buttons.

## Model and evaluation

The committed model was serialized with scikit-learn 1.8.0. On the committed dataset, the saved evaluation reports 86.0% accuracy and 0.837 macro F1 over 600 held-out rows. Labels come from a rule table applied to synthetic examples. Those scores measure agreement with the synthetic labels. Validating performance on real network data would require a separately labeled evaluation set.

To regenerate the synthetic data and retrain the model, run the following from the project root with the virtual environment active. These commands rewrite the dataset, model and metrics files. Use the tests to evaluate a temporary model without modifying those files.

```text
python data/build_dataset.py
python model.py
python -m pytest -q
```
