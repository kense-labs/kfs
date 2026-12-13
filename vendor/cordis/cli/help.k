import std;
import .schema;

namespace cordis_cli;

fn command_path(app: App&, command: i64, out: u8[>..]&) {
    var parents: i64[>..<] = [];
    var current = command;
    while current > 0 {
        parents.push(current);
        current = app.commands[current].parent;
    }
    out.append(app.commands[0].name);
    while parents.len > 0 {
        out.push(' ');
        out.append(app.commands[parents.pop()].name);
    }
}

fn help(app: App&, command: i64, out: u8[>..]&) {
    out.clear();
    var error: u8[>..] = [];
    if command < 0 || command >= app.commands.len || !validate(app, error) { return; }

    let selected = app.commands[command];
    if selected.summary.len > 0 { format(out, selected.summary, "\n\n"); }
    out.append("Usage: ");
    command_path(app, command, out);
    out.append(" [OPTIONS]");
    var children = false;
    for i in 1..app.commands.len {
        if app.commands[i].parent == command { children = true; break; }
    }
    if children { out.append(if selected.require_subcommand { " COMMAND" } else { " [COMMAND]" }); }
    if selected.arguments.len > 0 { format(out, " ", selected.arguments); }
    else if selected.max_args != 0 { out.append(" [ARGS]"); }
    out.push('\n');

    if children || command == 0 {
        out.append("\nCommands:\n");
        for i in 1..app.commands.len {
            let item = app.commands[i];
            if item.parent != command { continue; }
            format(out, "  ", item.name);
            if item.alias.len > 0 { format(out, " (", item.alias, ")"); }
            format(out, "  ", item.summary, "\n");
        }
        if command == 0 {
            out.append("  help        Show help for a command\n  completion  Generate a shell completion script\n");
        }
    }
    out.append("\nOptions:\n");
    for flag in app.flags {
        if !visible(app, command, flag) { continue; }
        out.append("  ");
        if flag.short != 0 {
            out.push('-');
            out.push(flag.short);
            out.append(", ");
        }
        format(out, "--", flag.name);
        if flag.kind != SWITCH {
            let value = if flag.value_name.len > 0 { flag.value_name } else { "VALUE" };
            format(out, " <", value, ">");
        }
        if flag.summary.len > 0 { format(out, "  ", flag.summary); }
        if flag.kind == CHOICE { format(out, " [", flag.choices, "]"); }
        if flag.required { out.append(" (required)"); }
        if flag.repeatable { out.append(" (repeatable)"); }
        if flag.has_default { format(out, " (default: ", flag.default_value, ")"); }
        out.push('\n');
    }
    out.append("  -h, --help  Show this help\n");
    if app.version.len > 0 { out.append("  --version   Show the version\n"); }
    if selected.examples.len > 0 { format(out, "\nExamples:\n", selected.examples, "\n"); }
}
