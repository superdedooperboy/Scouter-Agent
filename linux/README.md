# Linux Scouter

The Linux agent for [Scouter](../README.md): the same console and detection pipeline as the macOS
agent, with collectors rebuilt on Linux primitives (`/proc`, systemd, dpkg, journald, netlink and
inotify). It targets the Debian/Ubuntu family and needs Python 3.8 or later, standard library only.

```bash
sudo python3 agent.py                      # full-system view; drop sudo for your own processes only
sudo python3 agent.py --install-service    # always-on systemd service (recommended)
```

Then open <http://localhost:28787/> and [sign in](../docs/installation.md#signing-in-to-the-console) with the code
from `sudo scouter`, or from the terminal you started the agent in. Run `python3 agent.py --help` for every option.

The documentation covers both agents and notes where Linux differs:

- [Installation & options](../docs/installation.md#linux): the systemd service, supported
  distributions and managing the service.
- [What Scouter collects](../docs/collection.md#on-linux): Linux sources for each sensor, and
  [real-time events on Linux](../docs/collection.md#real-time-events-on-linux).
- [Deception (decoys)](../docs/deception.md) and [Privacy & safety](../docs/privacy-and-safety.md).
- [All guides](../docs/README.md).

## License

[Apache License 2.0](LICENSE)
