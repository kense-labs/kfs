import std;
import os;
import .parse;
import .help;
import .completion;

namespace cordis_cli;

fn report(app: App&, inv: Invocation&) -> i64 {
    var text: u8[>..] = [];
    if app.commands.len > 0 && valid_name(app.commands[0].name) {
        format(text, app.commands[0].name, ": ");
    }
    format(text, inv.error, "\n");
    if inv.code != "invalid_schema" {
        text.append("Try '");
        command_path(app, inv.command, text);
        text.append(" --help'.\n");
    }
    write_stderr(text);
    flush_stderr();
    return if inv.code == "invalid_schema" { 1 } else { USAGE_ERROR };
}

// Print the result of a built-in action after a successful parse.
fn render_action(app: App&, inv: Invocation&) -> i64 {
    var out: u8[>..] = [];
    if inv.action == HELP { help(app, inv.command, out); }
    else if inv.action == VERSION { format(out, app.commands[0].name, " ", app.version, "\n"); }
    else if inv.action == COMPLETE { complete(app, inv.positionals[..], out); }
    else if inv.positionals.len != 1 || !completion_script(app, inv.positionals[0], out) {
        diagnostic(inv, "invalid_shell", "usage: completion [bash|zsh|fish]");
        return report(app, inv);
    }
    write_stdout(out);
    flush_stdout();
    return 0;
}

// The caller owns process exit and chooses how to dispatch its typed handler.
fn run<Handler, Word>(app: App&, argv: const Word[:]) -> i64 {
    var inv = Invocation {};
    if !parse(app, argv, inv) { return report(app, inv); }
    if inv.action == EXECUTE { return Handler(app, inv); }
    return render_action(app, inv);
}
