"""R62 / R48 / R63 / R90: import rules, checked on the source files.

- The main program (main.py, gui.py and everything they import) never reaches the
  decryption module or an exchange module, and never mentions CRYPTO_PRIVATE_KEY_FILE.
- The exchange program never imports the network (network, socket).
"""

import ast
import os
import unittest

import helpers

MAIN_FILES = ("main", "gui")
EXCHANGE_MODULES = ("exchange_core", "exchange_gui", "exchange_main")


def _imports_of(path):
    with open(path, "r", encoding="utf-8") as f:
        tree = ast.parse(f.read())
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module.split(".")[0])
    return names


def closure(start_modules):
    """All modules reachable by imports, standard library included (by name)."""
    seen, todo = set(), list(start_modules)
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        path = os.path.join(helpers.APP_DIR, name + ".py")
        if os.path.exists(path):                 # only app modules are followed further
            todo.extend(_imports_of(path))
    return seen


def source(name):
    with open(os.path.join(helpers.APP_DIR, name + ".py"), "r", encoding="utf-8") as f:
        return f.read()


class MainProgramHasNoPrivateKeyTests(unittest.TestCase):
    def test_main_import_closure_excludes_decryption_and_exchange(self):
        seen = closure(MAIN_FILES)
        self.assertNotIn("elgamal_decrypt", seen)
        for module in EXCHANGE_MODULES:
            self.assertNotIn(module, seen)

    def test_main_program_sources_never_mention_the_key_variable(self):
        for module in sorted(m for m in closure(MAIN_FILES)
                             if os.path.exists(os.path.join(helpers.APP_DIR, m + ".py"))):
            self.assertNotIn("CRYPTO_PRIVATE_KEY_FILE", source(module), module)
            self.assertNotIn("elgamal_decrypt", source(module), module)

    def test_main_window_has_no_file_encryption(self):
        self.assertNotIn("file_crypto", closure(MAIN_FILES))


class ExchangeProgramHasNoNetworkTests(unittest.TestCase):
    def test_exchange_import_closure_excludes_the_network(self):
        seen = closure(["exchange_main"])
        for module in ("network", "socket", "gui", "main"):
            self.assertNotIn(module, seen)

    def test_exchange_sources_do_not_use_the_server_protocol(self):
        for module in EXCHANGE_MODULES:
            text = source(module)
            self.assertNotIn("get_certificate", text, module)
            self.assertNotIn("socket", text, module)


if __name__ == "__main__":
    unittest.main()
