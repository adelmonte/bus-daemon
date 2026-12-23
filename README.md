# bus-daemon

A message bus that speaks the D-Bus wire protocol, so every program that
talks to `dbus-daemon` talks to this unchanged. It replaces the daemon
only; programs keep using their own client libraries.

What it does differently:

- **It never starts programs.** When a call arrives for a name nobody
  holds, and the configuration names a service for it, the bus asks
  supervisor (init-sv) to start that service,
  holds the call, and delivers it when the service shows up. There is no
  setuid helper and no `.service` files.
- **One short TOML file instead of XML policy.** On the system bus every
  name has to be listed with its owner; optionally who may call it. On a
  session bus nothing has to be listed.
- **No XML is read, anywhere.** Files under `/usr/share/dbus-1/` are
  ignored.
- Runs without privileges: the system bus keeps root's name (supervisor
  only takes start requests from root) but drops every capability and
  limits itself to reading `/etc` and `/usr` (Landlock).

## Running

    bus-daemon --system      # listens on /run/dbus/system_bus_socket
    bus-daemon --session     # listens on $XDG_RUNTIME_DIR/bus

The package ships a supervisor service for the system bus (`bus-daemon`,
also answering to `dbus`). A session bus lives as long as the login:

    exec bus run niri --session

## The `bus` command

    bus list                 who is on the bus (--all: unnamed connections too)
    bus watch [RULE...]      print messages as they pass
    bus call NAME PATH INTERFACE.METHOD [ARG...]
    bus wait NAME [SECONDS]  return once NAME is on the bus
    bus reload               read the configuration again
    bus run COMMAND...       a session bus for the lifetime of COMMAND

`--system` picks the system bus, `--socket PATH` any other.

## Configuration

`/etc/bus-daemon/system.toml` and `/etc/bus-daemon/session.toml`; both are
commented. In short:

    [names."org.example.Thing"]
    owner = "root"                # who may take the name (system bus);
                                  # ["root", "thing"] for either
    service = "thing"             # supervisor service to start on demand
    callers = ["@wheel"]          # who may call anything on it
    open = ["org.example.Thing.Read", "org.freedesktop.DBus.Properties.*"]
                                  # what everybody else may call
    closed = ["org.example.Thing.Quit"]
                                  # what everybody else may not, whatever
                                  # `open` says
    blocked = true                # nobody may take it

Names that aren't in that file are looked for in the `.toml` files of two
folders, written the same way: `/etc/bus-daemon/system.d/`, for yourself,
then `/usr/share/bus-daemon/system.d/`, where packages put the names their
programs take (`session.d` for a session bus). An entry counts whole, from
the first place that has the name, so what you write always wins, `blocked`
too. A file is left out, with a line in the log, if it doesn't parse, names
what another file in its folder already does, or can be changed by others
than root; if it is one of yours, the names in it stay refused until it is
mended. `bus --system reload` reads all of it again.

A program asking for a system bus name that isn't listed is refused, with
a line in the log saying which name and which program.

## What isn't there

Only the `EXTERNAL` login (the kernel vouches for the user on a local
socket), so no TCP, no cookie files. No SELinux or AppArmor labels, no
eavesdropping match rules (use `bus watch`), no statistics interface.

## Install

Arch-style: `cd packaging && makepkg -si`. From source: `cargo build
--release`, then copy `target/release/bus-daemon` and `bus` to `/usr/bin`,
the files in `config/` to `/etc/bus-daemon/` and those in `services/` to
your supervisor service directory.
