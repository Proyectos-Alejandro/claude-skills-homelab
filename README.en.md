# Claude skills for your homelab

[![Tests](https://github.com/Proyectos-Alejandro/claude-skills-homelab/actions/workflows/pruebas.yml/badge.svg)](https://github.com/Proyectos-Alejandro/claude-skills-homelab/actions/workflows/pruebas.yml)

Skills that help Claude make your home server safer. Written in Spanish, with reports in Spanish or English.

**[Leer en español](README.md)**

## revisar-compose

Give it your `docker-compose.yml` and it tells you what to fix first, why, and with which change. Among other things, it detects:

- Databases and admin panels published to your whole network
- `docker.sock`, `privileged` and permissions that give control of the host
- Host disks passed to a container
- Passwords written in the file, or example passwords (it never prints them)
- Images without a pinned version

Claude changes nothing without asking you first.

### Install in Claude Code

```
/plugin marketplace add Proyectos-Alejandro/claude-skills-homelab
/plugin install homelab-seguro@claude-skills-homelab
```

Then ask something like *"is my docker-compose safe?"*. You need Python 3.9 or later and PyYAML (`python -m pip install pyyaml`).

### Install in the Claude app

Download `revisar-compose.zip` from the [latest release](https://github.com/Proyectos-Alejandro/claude-skills-homelab/releases/latest) and upload it in the skills section of Claude's settings.

### Use it without Claude

The script works on its own and never connects to the internet:

```bash
python skills/revisar-compose/scripts/revisar_compose.py docker-compose.yml --lang en
```

```
docker-compose.yml: services: 3, findings: 12
  [CRITICAL] portainer: mounts /var/run/docker.sock: whoever controls the container controls the host, even if it is read-only (socket-docker)
  [HIGH] db: publishes PostgreSQL (port 5432) on all interfaces (servicio-interno-expuesto)
  ...
```

`--json` prints JSON. It exits with code 1 if anything is high or critical, so you can use it in CI. Rule names stay in Spanish in both languages, so your filters keep working.

## Limits

It is an aid, not an audit. It does not read your `.env` files, look for vulnerabilities in images or know which ports your router opens. Every rule, with its sources and exceptions, is in [reglas.md](skills/revisar-compose/references/reglas.md) (in Spanish).

## Contributing

Found a false positive or a missing rule? Open an issue in English or Spanish with a piece of the compose file, **without passwords**. To run the tests:

```bash
python -m unittest discover -s tests
```

Made by [Alejandro Calvo Mateos](https://github.com/Proyectos-Alejandro). [MIT](LICENSE) license.
