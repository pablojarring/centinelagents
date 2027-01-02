"""Template injection: {{7*7}} in a name box that answers 49."""

import pytest

from centinelagents.swarm.graph import merge
from centinelagents.swarm.models import SourceFile
from centinelagents.swarm.patches import rule_edits, validate
from centinelagents.swarm.rules import scan_file

HEAD = "import jinja2, string\nfrom jinja2 import Environment, Template\nfrom flask import render_template_string, request\n"


def rules(code, path="app.py", lang="python"):
    return [f for f in scan_file(SourceFile(path=path, lang=lang, text=code)) if f.rule == "INJ-TEMPLATE"]


@pytest.mark.parametrize("line,severity", [
    ('render_template_string("<h1>" + name + "</h1>")', "HIGH"), ('render_template_string(f"Hi {request.args.get(\'n\')}")', "CRITICAL"),
    ('Template("Hello %s" % name).render()', "HIGH"), ('jinja2.Template("Hello {}".format(name))', "HIGH"), ('Environment().from_string(request.form["t"])', "CRITICAL"),
])
def test_python(line, severity):
    assert [f.severity for f in rules(HEAD + line)] == [severity]


@pytest.mark.parametrize("line", [
    'render_template_string("Hello {{ name }}", name=request.args["name"])', 'Template(open("x").read())', 'string.Template("Hello " + name)', 'Template("Hello {{ n }}").render(n=name)',
])
def test_python_as_data(line):
    assert not rules(HEAD + line)


def test_a_sandbox_lowers_it_but_does_not_silence_it():
    assert [f.severity for f in rules('from jinja2.sandbox import SandboxedEnvironment\nSandboxedEnvironment().from_string("Hi " + name)')] == ["MEDIUM"]


@pytest.mark.parametrize("lang,bad,good", [
    ("javascript", 'ejs.render("<h1>" + req.query.name + "</h1>")', 'ejs.render("<h1><%= name %></h1>", { name: req.query.name })'),
    ("javascript", "nunjucks.renderString(`Hi ${name}`)", "nunjucks.renderString('Hi {{ name }}', { name })"),
    ("javascript", "_.template(req.body.tpl)", "pug.renderFile('a.pug', { n: req.query.n })"),
    ("php", '$twig->createTemplate("Hello " . $_GET["name"]);', '$twig->createTemplate("Hello {{ name }}")->render(["name" => $_GET["name"]]);'),
    ("php", '$smarty->display("string:Hello $name");', '$smarty->display("index.tpl");'),
    ("ruby", 'ERB.new("Hello #{params[:name]}").result', 'ERB.new(File.read("a.erb")).result(binding)'),
    ("ruby", 'render inline: "Hello " + params[:name]', 'render inline: "Hello <%= @name %>"'),
    ("java", 'new Template("n", new StringReader("Hello " + name), cfg);', 'new Template("n", new StringReader("Hello ${name}"), cfg);'),
    ("java", 'velocity.evaluate(ctx, w, "tag", "Hello " + name);', 'velocity.evaluate(ctx, w, "tag", "Hello $name");'),
    ("go", 'template.New("x").Parse("Hello " + name)', 'template.New("x").Parse(`Hello {{.Name}}`)'),
    ("csharp", 'var t = Template.Parse("Hello " + name);', 'var t = Template.Parse("Hello {{ name }}");'),
])
def test_other_languages(lang, bad, good):
    assert rules(bad, "f", lang) and not rules(good, "f", lang)


@pytest.mark.parametrize("before,after", [
    ('render_template_string("<h1>Hello " + name + "</h1>")', 'render_template_string("<h1>Hello {{ name }}</h1>", name=name)'),
    ('render_template_string(f"Hi {request.args.get(\'who\')} {user.name}", x=1)', 'render_template_string("Hi {{ who }} {{ value }}", x=1, who=request.args.get(\'who\'), value=user.name)'),
    ('render_template_string("{{ name }} " + name, name=other)', 'render_template_string("{{ name }} {{ name_2 }}", name=other, name_2=name)'),
    ('render_template_string("%s" % name)', None), ('render_template_string("a" + name, **more)', None), ('render_template_string(f"{price:.2f}")', None),
])
def test_the_value_is_passed_as_data(before, after):
    sf = SourceFile(path="app.py", lang="python", text=HEAD + "x = " + before + "\n")
    found = merge(rules(sf.text))
    accepted, contents, _ = validate(rule_edits(found, {sf.path: sf}), found, {sf.path: sf})
    assert (contents.get("app.py", "").split("x = ")[-1].strip() if accepted else None) == after


def test_a_model_calling_it_code_injection_is_the_same_problem():
    found = rules(HEAD + 'render_template_string("a" + name)')
    twin = found[0].model_copy(update={"source": "llm", "rule": "LLM-1", "cwe": "CWE-94"})
    assert len(merge([*found, twin])) == 1
