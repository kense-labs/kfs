import std;
import .schema;
import .parse;

namespace cordis_cli;

fn suggestion(candidate: const u8[:], prefix: const u8[:], out: u8[>..]&) {
    if starts_with(candidate, prefix) { format(out, candidate, "\n"); }
}

fn complete_choices(flag: Flag, prefix: const u8[:], head: const u8[:], out: u8[>..]&) {
    if flag.kind == CHOICE {
        for choice in split(flag.choices, '|') {
            if starts_with(choice, prefix) { format(out, head, choice, "\n"); }
        }
    } else if flag.kind == SWITCH {
        if starts_with("true", prefix) { format(out, head, "true\n"); }
        if starts_with("false", prefix) { format(out, head, "false\n"); }
    }
}

// The final argument is the current word, including an empty word.
fn complete<Word>(app: App&, words: const Word[:], out: u8[>..]&) {
    out.clear();
    var inv = Invocation {};
    let prior = max(0, words.len - 1);
    let prefix: const u8[:] = if words.len == 0 { "" } else { words[prior] };
    if prior > 0 && words[0] == "completion" {
        var error: u8[>..] = [];
        if prior == 1 && validate(app, error) {
            suggestion("bash", prefix, out);
            suggestion("zsh", prefix, out);
            suggestion("fish", prefix, out);
        }
        return;
    }
    let helping = prior > 0 && words[0] == "help";
    let start = if helping { 1 } else { 0 };
    if !parse_impl(app, words[start..prior], inv, true) || inv.literal || inv.action != EXECUTE { return; }
    if inv.pending >= 0 {
        complete_choices(app.flags[inv.pending], prefix, "", out);
        return;
    }
    if starts_with(prefix, "--") {
        let name, value, attached = split_once(prefix[2..], '=');
        if attached {
            let idx = flag_index(app, inv.command, name);
            if idx >= 0 && (app.flags[idx].repeatable || count(inv, idx) == 0) {
                complete_choices(app.flags[idx], value, prefix[..name.len + 3], out);
            }
            return;
        }
    }
    if inv.positionals.len == 0 {
        for i in 1..app.commands.len {
            let item = app.commands[i];
            if item.parent != inv.command || local_option(app, inv, i) >= 0 { continue; }
            suggestion(item.name, prefix, out);
            if item.alias.len > 0 { suggestion(item.alias, prefix, out); }
        }
        if inv.command == 0 && !helping {
            suggestion("help", prefix, out);
            suggestion("completion", prefix, out);
        }
    }
    if helping || (prefix.len > 0 && prefix[0] != '-') { return; }
    for i in app.flags.len {
        let flag = app.flags[i];
        if !visible(app, inv.command, flag) || (!flag.repeatable && count(inv, i) > 0) { continue; }
        suggestion(str("--", flag.name), prefix, out);
        if flag.short != 0 && prefix.len > 0 && !starts_with(prefix, "--") {
            var short: u8[2] = ['-', 0];
            short[1] = flag.short;
            suggestion(short[..], prefix, out);
        }
    }
    if prefix.len > 0 { suggestion("-h", prefix, out); }
    suggestion("--help", prefix, out);
    if app.version.len > 0 { suggestion("--version", prefix, out); }
}

fn completion_script(app: App&, shell: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var error: u8[>..] = [];
    if !validate(app, error) { return false; }
    let name = app.commands[0].name;
    var fn_name: u8[>..] = [];
    fn_name.append("_cordis_");
    for b in name { fn_name.push(if b == '-' { '_' } else { b }); }

    if shell == "bash" {
        format(out, fn_name, "() {\n",
               "    local item last cword current trim_value\n    local -a words\n    COMPREPLY=()\n",
               "    if declare -F _get_comp_words_by_ref >/dev/null; then\n",
               "        _get_comp_words_by_ref -n = words cword\n    else\n",
               "        words=(\"${COMP_WORDS[@]}\")\n        cword=$COMP_CWORD\n    fi\n",
               "    if (( cword < 1 )); then return; fi\n    last=$((cword - 1))\n",
               "    current=\"${words[cword]-}\"\n    trim_value=\n",
               "    if [[ $COMP_WORDBREAKS == *=* ]]; then\n",
               "        if [[ $current == --*=* ]]; then\n            trim_value=1\n",
               "        elif (( cword > 2 )) && [[ ${words[cword-1]} == = && ${words[cword-2]} == --* ]]; then\n",
               "            current=\"${words[cword-2]}=$current\"\n            last=$((last - 2))\n            trim_value=1\n",
               "        elif (( cword > 1 )) && [[ $current == = && ${words[cword-1]} == --* ]]; then\n",
               "            current=\"${words[cword-1]}=\"\n            last=$((last - 1))\n            trim_value=1\n",
               "        fi\n    fi\n",
               "    while IFS= read -r item; do\n",
               "        if [[ -n $trim_value ]]; then item=\"${item#*=}\"; fi\n",
               "        COMPREPLY+=(\"$item\")\n    done < <(\n",
               "        command ", name,
               " __complete \"${words[@]:1:last}\" \"$current\"\n    )\n}\n",
               "complete -F ", fn_name, " ", name, "\n");
        return true;
    }
    if shell == "zsh" {
        format(out, "#compdef ", name, "\n", fn_name, "() {\n",
               "    local -a previous\n    local candidates\n",
               "    if (( CURRENT > 2 )); then previous=(\"${(@)words[2,CURRENT-1]}\"); fi\n",
               "    candidates=\"$(command ", name,
               " __complete \"${previous[@]}\" \"${words[CURRENT]}\")\"\n",
               "    if [[ -n $candidates ]]; then compadd -- \"${(@f)candidates}\"; fi\n}\n",
               "compdef ", fn_name, " ", name, "\n");
        return true;
    }
    if shell == "fish" {
        format(out, "function ", fn_name, "\n",
               "    set -l previous (commandline -opc)\n",
               "    if set -q previous[1]\n        set -e previous[1]\n    end\n",
               "    set -l current \"\"\n    set -l token (commandline -ct)\n",
               "    if set -q token[1]\n        set current \"$token\"\n    end\n",
               "    command ", name, " __complete $previous \"$current\"\nend\n",
               "complete -c ", name, " -f -a '(", fn_name, ")'\n");
        return true;
    }
    return false;
}
