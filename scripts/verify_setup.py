import sys, subprocess
import sqlalchemy, pandas, sklearn, xgboost, github, lizard, fastapi
import tree_sitter_java as tsjava
from tree_sitter import Language, Parser

print("Python:", sys.version.split()[0])

parser = Parser(Language(tsjava.language()))
tree = parser.parse(b"class A { void hi() {} }")
print("tree-sitter root:", tree.root_node.type)

url = "postgresql+psycopg2://capstone:capstone@localhost:5432/codereview"
e = sqlalchemy.create_engine(url)
with e.connect() as c:
    q = sqlalchemy.text("select version()")
    print("postgres:", c.execute(q).scalar()[:30])

v = subprocess.run(["semgrep","--version"], capture_output=True, text=True).stdout.strip()
print("semgrep:", v)
print("\nAll checks passed.")
