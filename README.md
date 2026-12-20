# Qinglong

A [Wox](https://github.com/Wox-launcher/Wox) plugin for viewing, running, and managing scheduled tasks on your self-hosted [Qinglong](https://github.com/whyour/qinglong) panel without leaving the launcher.

## Preview

![Qinglong help command](screenshot.jpg)

## Features

- List all cron tasks, or search them by name, command, schedule, or label
- Filter tasks with `running`, `enabled`, and `disabled` commands
- Run, stop, enable, and disable tasks directly from Wox
- View task scripts and retained logs, including logs in a standalone window
- Get notified when a task you started finishes
- Homepage widgets: a task list of running/upcoming tasks and a task summary

## Install

Requires Wox 2.5.3 or later.

```shell
wpm install Qinglong
```

## Setup

1. Open the plugin settings in Wox and fill in:
   - **Qinglong address** — the base URL of your panel, e.g. `https://ql.example.com` or `http://192.168.1.10:5700`. A reverse-proxy path prefix is supported, and a trailing `/open` is optional.
   - **Client ID** and **Client Secret** — credentials of an application created in Qinglong.
2. In Qinglong, go to **System Settings → Application Settings** and create an application with the following permissions:
   - `crons` (required) — view and manage cron tasks
   - `logs:read` — view retained logs
   - script read permission, e.g. `scripts:read` (depending on your Qinglong version) — view task scripts
3. The Client Secret is stored on this machine only and is never synced.

On first use, Wox may ask you to approve network access to your Qinglong host.

## Usage

Trigger the plugin with `ql`.

| Command | Description |
| --- | --- |
| `ql` | List all cron tasks |
| `ql <keyword>` | Search tasks by name, command, schedule, or label |
| `ql running` | Show tasks that are running or queued |
| `ql enabled` | Show tasks that are not disabled |
| `ql disabled` | Show disabled tasks |
| `ql log <task ID> [log file]` | List retained logs of a task, or open one log by its file name |
| `ql help` | Show usage for all commands |

### Task actions

Press `Enter` on a task to trigger its default action; use the action menu for more:

- Run now, Stop, Enable, Disable
- View log (and view this log in a window, refresh, or copy)
- View script (and copy the full script)
- Copy command
- Open Qinglong panel

Running or queued tasks always default to **View log** to avoid accidentally running them again.

### Widgets

- **Task list** — running and queued tasks first, followed by the tasks that will run soonest. The number of tasks shown can be set from 1 to 12 (default: 3).
- **Task summary** — counts of running, queued, idle, and disabled tasks.

## Settings

| Setting | Description |
| --- | --- |
| Qinglong address | Base URL of your Qinglong panel |
| Client ID | Client ID of the Qinglong application |
| Client Secret | Client Secret of the Qinglong application |
| Notify when a task finishes | Poll a task started from Wox every 30 seconds and show a toast plus an attention item when it finishes (default: on) |
| Show absolute time | Show last/next run times as concrete dates instead of relative text |
| Timezone offset (hours) | Offset from UTC used when absolute time is enabled, e.g. `8`, `-5`, or `5.5` (default: `0`) |
| Default task action | Action performed on `Enter`: View log, Run now, View script, or Open Qinglong panel (default: View log) |

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 dragonish.
