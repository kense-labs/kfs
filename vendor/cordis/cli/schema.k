// The statically composed Cordis CLI service contract.
import std;

namespace cordis_cli;

let API_VERSION: i64 = 1;
let USAGE_ERROR: i64 = 2;

let SWITCH: i64 = 0;
let TEXT: i64 = 1;
let INTEGER: i64 = 2;
let CHOICE: i64 = 3;

let EXECUTE: i64 = 0;
let HELP: i64 = 1;
let VERSION: i64 = 2;
let COMPLETION: i64 = 3;
let COMPLETE: i64 = 4;

// Commands are indexed in declaration order. Index zero describes the app.
struct Command {
    name: const u8[:] = "",
    alias: const u8[:] = "",
    parent: i64 = 0,
    summary: const u8[:] = "",
    arguments: const u8[:] = "",
    examples: const u8[:] = "",
    min_args: i64 = 0,
    max_args: i64 = 0, // -1 allows any number
    require_subcommand: bool = false,
    passthrough: bool = false,
    passthrough_after: i64 = 1, // positional count before forwarding the remaining tokens
    option_scope: i64 = -1, // share options declared by an earlier sibling
}

struct Flag {
    command: i64 = 0,
    name: const u8[:] = "", // spelling without --
    short: u8 = 0,          // zero omits the short form
    kind: i64 = SWITCH,
    value_name: const u8[:] = "",
    summary: const u8[:] = "",
    choices: const u8[:] = "", // pipe-separated tokens for CHOICE
    default_value: const u8[:] = "",
    has_default: bool = false,
    repeatable: bool = false,
    required: bool = false,
    inherit: bool = false,
    allow_dash_value: bool = false, // allow a separate value starting with a single dash
}

struct App {
    commands: const Command[:] = [],
    flags: const Flag[:] = [],
    version: const u8[:] = "",
    allow_dash_positionals: bool = false,
}

struct Value {
    flag: i64 = -1,
    text: const u8[:] = "",
}

root struct Invocation {
    command: i64 = 0,
    action: i64 = EXECUTE,
    pending: i64 = -1,
    literal: bool = false,
    code: const u8[:] = "",
    values: Value[>..<] = [],
    positionals: (const u8[:])[>..] = [],
    error: u8[>..] = [],
}

fn ascii_letter(b: u8) -> bool {
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z');
}

fn ascii_digit(b: u8) -> bool { return b >= '0' && b <= '9'; }

fn valid_name(name: const u8[:]) -> bool {
    if name.len == 0 || !ascii_letter(name[0]) { return false; }
    for b in name {
        if !ascii_letter(b) && !ascii_digit(b) && b != '-' && b != '_' { return false; }
    }
    return true;
}

fn reserved_command(name: const u8[:]) -> bool {
    return name == "help" || name == "completion" || name == "__complete";
}

fn visible(app: App&, command: i64, flag: Flag) -> bool {
    if command == flag.command || app.commands[command].option_scope == flag.command { return true; }
    if !flag.inherit { return false; }
    var parent = command;
    while parent > 0 {
        parent = app.commands[parent].parent;
        if parent == flag.command || app.commands[parent].option_scope == flag.command { return true; }
    }
    return false;
}

fn child(app: App&, command: i64, word: const u8[:]) -> i64 {
    if word.len == 0 { return -1; }
    for i in 1..app.commands.len {
        let entry = app.commands[i];
        if entry.parent == command && (entry.name == word || entry.alias == word) { return i; }
    }
    return -1;
}

fn choice_valid(choices: const u8[:], value: const u8[:]) -> bool {
    for item in split(choices, '|') { if item == value { return true; } }
    return false;
}

fn signed_integer(text: const u8[:]) -> i64, bool {
    let bits, ok = parse_int_bits(text, true);
    return bits as! i64, ok;
}

fn value_valid(flag: Flag, value: const u8[:]) -> bool {
    if flag.kind == SWITCH { return value == "true" || value == "false"; }
    if flag.kind == INTEGER {
        let _, ok = signed_integer(value);
        return ok;
    }
    if flag.kind == CHOICE { return choice_valid(flag.choices, value); }
    return true;
}

fn validate(app: App&, error: u8[>..]&) -> bool {
    error.clear();
    if app.commands.len == 0 {
        error.append("the app needs a root command");
        return false;
    }
    for i in app.commands.len {
        let command = app.commands[i];
        if !valid_name(command.name) || (i > 0 && (command.parent < 0 || command.parent >= i)) ||
           command.min_args < 0 || command.max_args < -1 ||
           (command.max_args >= 0 && command.min_args > command.max_args) ||
           (command.passthrough && (command.passthrough_after < 1 ||
            (command.max_args >= 0 && command.passthrough_after > command.max_args))) ||
           command.option_scope < -1 || (command.option_scope >= 0 &&
            (command.option_scope == 0 || command.option_scope >= i ||
             app.commands[command.option_scope].parent != command.parent)) ||
           (command.alias.len > 0 && (!valid_name(command.alias) || command.alias == command.name)) ||
           (i > 0 && command.parent == 0 && (reserved_command(command.name) || reserved_command(command.alias))) {
            format(error, "invalid command definition at index ", i);
            return false;
        }
        if command.require_subcommand {
            var has_child = false;
            for j in (i + 1)..app.commands.len {
                if app.commands[j].parent == i { has_child = true; break; }
            }
            if !has_child {
                format(error, "command requires a subcommand but has no children: ", command.name);
                return false;
            }
        }
        if i == 0 { continue; }
        if child(app, command.parent, command.name) != i ||
           (command.alias.len > 0 && child(app, command.parent, command.alias) != i) {
            format(error, "duplicate command or alias: ", command.name);
            return false;
        }
    }
    for i in app.flags.len {
        let flag = app.flags[i];
        if flag.command < 0 || flag.command >= app.commands.len || !valid_name(flag.name) ||
           flag.name == "help" || flag.name == "version" ||
           (flag.short != 0 && (!ascii_letter(flag.short) || flag.short == 'h')) ||
           flag.kind < SWITCH || flag.kind > CHOICE ||
           (flag.has_default && (flag.required || !value_valid(flag, flag.default_value))) {
            format(error, "invalid option definition at index ", i);
            return false;
        }
        if flag.kind == CHOICE {
            if flag.choices.len == 0 {
                format(error, "empty choices for --", flag.name);
                return false;
            }
            for choice in split(flag.choices, '|') {
                if choice.len == 0 {
                    format(error, "empty choice for --", flag.name);
                    return false;
                }
                for byte in choice {
                    if byte <= 32 || byte == 127 {
                        format(error, "choices must be single tokens for --", flag.name);
                        return false;
                    }
                }
            }
        }
        for j in i {
            let other = app.flags[j];
            if flag.name == other.name || (flag.short != 0 && flag.short == other.short) {
                for scope in app.commands.len {
                    if visible(app, scope, flag) && visible(app, scope, other) {
                        format(error, "ambiguous option --", flag.name);
                        return false;
                    }
                }
            }
        }
    }
    return true;
}

fn count(inv: Invocation&, flag: i64) -> i64 {
    var seen = 0;
    for entry in inv.values { if entry.flag == flag { seen += 1; } }
    return seen;
}

fn get(app: App&, inv: Invocation&, flag: i64, occurrence: i64 = -1) -> const u8[:] {
    if flag < 0 || flag >= app.flags.len { return ""; }
    var seen = 0;
    var last = -1;
    for i in inv.values.len {
        if inv.values[i].flag != flag { continue; }
        if occurrence == seen { return inv.values[i].text; }
        last = i;
        seen += 1;
    }
    if occurrence >= 0 { return ""; }
    if last >= 0 { return inv.values[last].text; }
    return if app.flags[flag].has_default { app.flags[flag].default_value } else { "" };
}

fn get_bool(app: App&, inv: Invocation&, flag: i64) -> bool { return get(app, inv, flag) == "true"; }

fn get_int(app: App&, inv: Invocation&, flag: i64, occurrence: i64 = -1) -> i64, bool {
    return signed_integer(get(app, inv, flag, occurrence));
}
