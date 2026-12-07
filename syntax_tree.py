"""Parse local source using bundled grammars, without executing project code."""
from tree_sitter import Language, Parser
import tree_sitter_go
import tree_sitter_javascript
import tree_sitter_rust
from audit_workspace import FILE_BYTES

LANGUAGES = {name: Language(grammar.language()) for name, grammar in (
    ('Go', tree_sitter_go), ('JavaScript', tree_sitter_javascript), ('Rust', tree_sitter_rust))}


def syntax(language, source):
    data = source.encode()
    if len(data) > FILE_BYTES:
        raise ValueError(f'{language} source exceeds the file size limit')
    root = Parser(LANGUAGES[language]).parse(data).root_node
    if root.has_error or root.descendant_count > 100000:
        raise ValueError(f'{language} source has unsupported syntax or exceeds the syntax tree limit')
    return root


def walk(root):
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.named_children))


def field(node, name):
    return node.child_by_field_name(name)


def label(node):
    return node.text.decode() if node is not None else ''


def literal(node):
    value = label(node)
    if len(value) >= 2 and value[0] in (chr(34), chr(39), chr(96)) and value[0] == value[-1] and '\\' not in value:
        return value[1:-1]
    return ''


def content(node):
    return [child for child in node.named_children if child.type not in ('comment', 'line_comment', 'block_comment')]


def replace_spans(text, changes):
    raw = text.encode()
    for start, end, value in sorted(changes, reverse=True):
        raw = raw[:start] + value.encode() + raw[end:]
    return raw.decode()
