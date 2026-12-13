// Parse argv without I/O, process exits, or command execution.
import std;
import .schema;

namespace cordis_cli;

fn diagnostic(inv: Invocation&, code: const u8[:], message: const u8[:],
              token: const u8[:] = "", hint: const u8[:] = "") -> bool {
    inv.code = code;
    inv.error.append(message);
    if token.len > 0 {
        inv.error.append(" '");
        for b in token[..min(token.len, 80)] {
            inv.error.push(if b < 32 || b == 127 { '?' } else { b });
        }
        if token.len > 80 { inv.error.append("..."); }
        inv.error.push('\'');
    }
    if hint.len > 0 { format(inv.error, ". Did you mean '", hint, "'?"); }
    return false;
}

fn close_spelling(a: const u8[:], b: const u8[:]) -> bool {
    if a.len < 2 || b.len < 2 || abs(a.len - b.len) > 1 || a == b { return false; }
    var i = 0;
    while i < min(a.len, b.len) && a[i] == b[i] { i += 1; }
    if a.len < b.len { return a[i..] == b[i + 1..]; }
    if a.len > b.len { return a[i + 1..] == b[i..]; }
    if a[i + 1..] == b[i + 1..] { return true; }
    return i + 1 < a.len && a[i] == b[i + 1] && a[i + 1] == b[i] && a[i + 2..] == b[i + 2..];
}

fn command_hint(app: App&, command: i64, word: const u8[:]) -> const u8[:] {
    for i in 1..app.commands.len {
        let entry = app.commands[i];
        if entry.parent == command && close_spelling(word, entry.name) { return entry.name; }
    }
    return "";
}

fn flag_index(app: App&, command: i64, long: const u8[:], short: u8 = 0) -> i64 {
    for i in app.flags.len {
        let flag = app.flags[i];
        if visible(app, command, flag) &&
           ((short == 0 && flag.name == long) || (short != 0 && flag.short == short)) { return i; }
    }
    return -1;
}

fn flag_hint(app: App&, command: i64, word: const u8[:]) -> const u8[:] {
    for flag in app.flags {
        if visible(app, command, flag) && close_spelling(word, flag.name) { return flag.name; }
    }
    return "";
}

fn add_value(app: App&, inv: Invocation&, idx: i64, value: const u8[:]) -> bool {
    let flag = app.flags[idx];
    if !flag.repeatable && count(inv, idx) > 0 {
        return diagnostic(inv, "duplicate_option", "option can only be used once", str("--", flag.name));
    }
    if !value_valid(flag, value) {
        let option = str("--", flag.name);
        if flag.kind == INTEGER { return diagnostic(inv, "invalid_value", "expected a signed integer for", option); }
        if flag.kind == SWITCH { return diagnostic(inv, "invalid_value", "expected true or false for", option); }
        diagnostic(inv, "invalid_value", "invalid value for", option);
        format(inv.error, ". Choose one of: ", flag.choices);
        return false;
    }
    inv.values.push(Value { flag: idx, text: value });
    return true;
}

fn take_value<Word>(app: App&, inv: Invocation&, idx: i64, attached: bool, tail: const u8[:],
              argv: const Word[:], at: i64&, partial: bool) -> bool {
    let flag = app.flags[idx];
    if attached { return add_value(app, inv, idx, tail); }
    if flag.kind == SWITCH { return add_value(app, inv, idx, "true"); }
    if at == argv.len && partial {
        inv.pending = idx;
        return true;
    }
    if at >= argv.len || (argv[at].len > 1 && argv[at][0] == '-' &&
                          !(flag.kind == INTEGER && ascii_digit(argv[at][1])) &&
                          !(flag.allow_dash_value && argv[at][1] != '-')) {
        return diagnostic(inv, "missing_value", "option needs a value", str("--", flag.name));
    }
    let value = argv[at];
    at += 1;
    return add_value(app, inv, idx, value);
}

fn parse_long<Word>(app: App&, inv: Invocation&, word: const u8[:], argv: const Word[:],
              at: i64&, partial: bool) -> bool {
    let name, value, attached = split_once(word[2..], '=');
    if !attached && name == "help" { inv.action = HELP; return true; }
    if !attached && name == "version" && app.version.len > 0 { inv.action = VERSION; return true; }
    let idx = flag_index(app, inv.command, name);
    if idx >= 0 { return take_value(app, inv, idx, attached, value, argv, at, partial); }
    let hint = flag_hint(app, inv.command, name);
    if hint.len > 0 { return diagnostic(inv, "unknown_option", "unknown option", str("--", name), str("--", hint)); }
    return diagnostic(inv, "unknown_option", "unknown option", str("--", name));
}

fn parse_short<Word>(app: App&, inv: Invocation&, word: const u8[:], argv: const Word[:],
               at: i64&, partial: bool) -> bool {
    var p = 1;
    while p < word.len {
        let short = word[p];
        p += 1;
        if short == 'h' { inv.action = HELP; return true; }
        let idx = flag_index(app, inv.command, "", short);
        if idx < 0 {
            var label: u8[2] = ['-', 0];
            label[1] = short;
            return diagnostic(inv, "unknown_option", "unknown option", label[..]);
        }
        let tail = word[p..];
        if tail.len > 0 && tail[0] == '=' { return add_value(app, inv, idx, tail[1..]); }
        if app.flags[idx].kind != SWITCH {
            return take_value(app, inv, idx, tail.len > 0, tail, argv, at, partial);
        }
        if !add_value(app, inv, idx, "true") { return false; }
    }
    return true;
}

fn local_option(app: App&, inv: Invocation&, id: i64) -> i64 {
    for entry in inv.values {
        if !visible(app, id, app.flags[entry.flag]) {
            return entry.flag;
        }
    }
    return -1;
}

fn select_child(app: App&, inv: Invocation&, id: i64) -> bool {
    let option = local_option(app, inv, id);
    if option >= 0 {
        return diagnostic(inv, "local_option", "parent option is local to its command",
                          str("--", app.flags[option].name));
    }
    inv.command = id;
    return true;
}

fn parse_impl<Word>(app: App&, argv: const Word[:], inv: Invocation&, partial: bool) -> bool {
    inv.command = 0;
    inv.action = EXECUTE;
    inv.pending = -1;
    inv.literal = false;
    inv.code = "";
    inv.error.clear();
    inv.values.clear();
    inv.positionals.clear();
    if !validate(app, inv.error) { inv.code = "invalid_schema"; return false; }

    var at = 0;
    if !partial && argv.len > 0 {
        if argv[0] == "completion" || argv[0] == "__complete" {
            inv.action = if argv[0] == "completion" { COMPLETION } else { COMPLETE };
            for arg in argv[1..] { inv.positionals.push(arg); }
            return true;
        }
    }

    while at < argv.len {
        let word = argv[at];
        at += 1;
        if !inv.literal && word == "--" { inv.literal = true; continue; }
        if !partial && !inv.literal && inv.command == 0 && inv.positionals.len == 0 && word == "help" {
            for name in argv[at..] {
                let id = child(app, inv.command, name);
                if id < 0 {
                    return diagnostic(inv, "unknown_command", "unknown command", name,
                                      command_hint(app, inv.command, name));
                }
                inv.command = id;
            }
            inv.action = HELP;
            return true;
        }
        if !inv.literal && word.len > 1 && word[0] == '-' &&
           (!app.allow_dash_positionals || inv.command == 0 || word[1] == '-' ||
            word == "-h" || flag_index(app, inv.command, "", word[1]) >= 0) {
            let ok = if word[1] == '-' { parse_long(app, inv, word, argv, at, partial) }
                     else { parse_short(app, inv, word, argv, at, partial) };
            if !ok || inv.action != EXECUTE { return ok; }
            continue;
        }
        let command = app.commands[inv.command];
        if !inv.literal && inv.positionals.len == 0 {
            let id = child(app, inv.command, word);
            if id >= 0 {
                if !select_child(app, inv, id) { return false; }
                continue;
            }
            if command.require_subcommand {
                return diagnostic(inv, "unknown_command", "unknown command", word,
                                  command_hint(app, inv.command, word));
            }
        }
        inv.positionals.push(word);
        if command.passthrough && inv.positionals.len >= command.passthrough_after { inv.literal = true; }
    }

    if partial { return true; }
    let command = app.commands[inv.command];
    if command.require_subcommand { return diagnostic(inv, "missing_command", "a subcommand is required"); }
    if inv.positionals.len < command.min_args {
        return diagnostic(inv, "missing_argument", "missing positional arguments", command.arguments);
    }
    if command.max_args >= 0 && inv.positionals.len > command.max_args {
        return diagnostic(inv, "unexpected_argument", "too many positional arguments");
    }
    for i in app.flags.len {
        let flag = app.flags[i];
        if flag.required && visible(app, inv.command, flag) && count(inv, i) == 0 {
            return diagnostic(inv, "required_option", "required option is missing", str("--", flag.name));
        }
    }
    return true;
}

fn parse<Word>(app: App&, argv: const Word[:], inv: Invocation&) -> bool {
    return parse_impl(app, argv, inv, false);
}
