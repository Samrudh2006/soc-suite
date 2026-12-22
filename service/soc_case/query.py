"""Bounded SIEM-style query parser. Values never become SQL syntax."""
from __future__ import annotations

from dataclasses import dataclass
import re

from psycopg import sql


FIELDS = frozenset({'case', 'title', 'tool', 'status', 'assignee', 'kind', 'rule', 'host',
                    'src', 'dst', 'domain', 'technique', 'severity', 'score', 'verdict',
                    'category', 'entity', 'text'})
GROUP_FIELDS = frozenset({'rule', 'host', 'technique'})
CONTAINS_FIELDS = frozenset({'title','text'})
TOKENS = re.compile(r'\s+|(?P<phrase>"(?:[^"\\]|\\["\\])*")|(?P<punct>[()|])|(?P<word>[^\s"()|]+)')
MAX_QUERY = 1024
MAX_TERMS = 24
MAX_TOKENS = 80
MAX_DEPTH = 9


class QueryError(ValueError):
    pass


@dataclass(frozen=True)
class Term:
    field: str | None
    value: str


@dataclass(frozen=True)
class Node:
    op: str
    first: Term | Node
    second: Term | Node | None = None


@dataclass(frozen=True)
class Query:
    root: Term | Node | None
    group: str | None


def tokens_of(query: str) -> list[tuple[str,str]]:
    if len(query) > MAX_QUERY:
        raise QueryError(f'Keep the query to {MAX_QUERY} characters.')
    tokens = []
    offset = 0
    while offset < len(query):
        match = TOKENS.match(query, offset)
        if match is None:
            raise QueryError(f'Invalid quoted phrase near character {offset + 1}.')
        offset = match.end()
        kind, value = match.lastgroup, match.group()
        if kind == 'phrase':
            tokens.append((kind, re.sub(r'\\(["\\])', r'\1', value[1:-1])))
        elif kind == 'punct':
            tokens.append((value,value))
        elif kind == 'word':
            tokens.append((value.upper() if value.upper() in {'AND','OR','NOT'} else kind, value))
        if len(tokens) > MAX_TOKENS:
            raise QueryError('Use fewer query terms and operators.')
    return tokens


class Parser:
    def __init__(self, tokens):
        self.tokens = tokens
        self.pos = 0
        self.terms = 0

    def look(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else ('end','')

    def accept(self, kind):
        if self.look()[0] == kind:
            self.pos += 1
            return True
        return False

    def or_terms(self, depth):
        expr = self.and_terms(depth)
        while self.accept('OR'):
            expr = Node('OR', expr, self.and_terms(depth))
        return expr

    def and_terms(self, depth):
        expr = self.unary(depth)
        while self.look()[0] in {'AND','word','phrase','(','NOT'}:
            self.accept('AND')  # Adjacent terms are an implicit AND.
            expr = Node('AND', expr, self.unary(depth))
        return expr

    def unary(self, depth):
        if depth > MAX_DEPTH:
            raise QueryError('The query is nested too deeply.')
        if self.accept('NOT'):
            return Node('NOT', self.unary(depth+1))
        if self.accept('('):
            result = self.or_terms(depth+1)
            if not self.accept(')'):
                raise QueryError('Close every opening parenthesis.')
            return result
        return self.term()

    def term(self):
        kind, value = self.look()
        if kind not in {'word','phrase'}:
            raise QueryError('Expected a word, field:value, or quoted phrase.')
        self.pos += 1
        field = None
        if kind == 'word' and ':' in value:
            field, value = value.split(':', 1)
            field = field.lower()
            if field not in FIELDS:
                raise QueryError('Unknown search field. See the field list.')
            if not value:
                k, value = self.look()
                if k not in {'word','phrase'}:
                    raise QueryError('Add a value after the field name.')
                self.pos += 1
        self.terms += 1
        if self.terms > MAX_TERMS:
            raise QueryError(f'Use at most {MAX_TERMS} search terms.')
        if not value.strip() or len(value) > 200 or any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise QueryError('Search values must be 1 to 200 printable characters.')
        if sum(c in '*?' for c in value) > 12:
            raise QueryError('Use at most 12 wildcard characters per term.')
        return Term(field, value)


def parse_query(query: str) -> Query:
    tokens = tokens_of(query)
    try:
        pipe = next(i for i,t in enumerate(tokens) if t[0] == '|')
    except StopIteration:
        pipe = len(tokens)
    group = None
    if pipe < len(tokens):
        rest = tokens[pipe+1:]
        if len(rest) != 4 or any(kind != 'word' for kind, _ in rest):
            raise QueryError('Use one pipe: | stats count by rule, host, or technique.')
        words = [v.lower() for _,v in rest]
        if words[:3] != ['stats','count','by'] or words[3] not in GROUP_FIELDS:
            raise QueryError('Supported aggregation fields: rule, host, technique.')
        group = words[3]
    parser = Parser(tokens[:pipe])
    expr = parser.or_terms(0) if parser.tokens else None
    if parser.look()[0] != 'end':
        raise QueryError('Unexpected token after the filter.')
    return Query(expr, group)


def like_pattern(value, contains):
    quoted = {'%':r'\%', '_':r'\_', '\\':r'\\', '*':'%', '?':'_'}
    pattern = ''.join(quoted.get(char,char) for char in value)
    return f'%{pattern}%' if contains else pattern


def compile_filter(node):
    """Build only fixed SQL templates; return all input text in bound parameters."""
    if node is None:
        return sql.SQL('true'), []
    if isinstance(node, Term):
        inside = node.field is None or node.field in CONTAINS_FIELDS
        return sql.SQL('soc.q_match(m.document, %s, %s)'), [node.field,like_pattern(node.value,inside)]
    first, left = compile_filter(node.first)
    if node.op == 'NOT':
        return sql.SQL('(not {})').format(first), left
    second, right = compile_filter(node.second)
    templates = {'AND':sql.SQL('({} and {})'), 'OR':sql.SQL('({} or {})')}
    return templates[node.op].format(first,second), [*left,*right]


BASE_SQL = sql.SQL("""
with prepared as materialized (
  select c.id as case_id,q.ordinal,q.kind,c.title,c.tool,c.status,c.created_at,q.omitted,
         q.document || jsonb_build_object('case',jsonb_build_array(c.id::text),
           'kind',jsonb_build_array(q.kind),'title',jsonb_build_array(c.title),'tool',jsonb_build_array(c.tool),
           'status',jsonb_build_array(c.status),'assignee',jsonb_build_array(a.name,c.assignee_id::text)) as document
  from soc.query_rows q
  -- Primary-key lookups stay index lookups even before statistics catch up with a bulk insert.
  cross join lateral (select c.id,c.title,c.tool,c.status,c.created_at,c.assignee_id
                      from soc.cases c where c.id=q.case_id and c.workspace_id=q.workspace_id
                      limit 1) c
  left join lateral (select m.name from soc.members m
                     where m.workspace_id=q.workspace_id and m.user_id=c.assignee_id
                     limit 1) a on true
  where q.workspace_id=%s
), matched as materialized (
  select m.* from prepared m where {}
), summary as (
  select count(*) as matched_rows,count(distinct case_id) as matched_cases from matched
), projection as (
  select count(*) filter (where omitted>0) as partial_cases,coalesce(sum(omitted),0) as omitted_rows from prepared
)
{}
""")

ROWS_SQL = sql.SQL("""
, listed as (
  select case_id,ordinal,kind,title,tool,status,created_at,
         document#>>'{rule,0}' as rule,coalesce(document->'host','[]'::jsonb) as hosts,
         coalesce(document->'technique','[]'::jsonb) as techniques,
         document#>>'{text,0}' as preview
  from matched order by created_at desc,case_id desc,ordinal limit 100
)
select to_jsonb(summary) || to_jsonb(projection) || jsonb_build_object(
    'mode','rows','rows',coalesce((select jsonb_agg(to_jsonb(listed) order by created_at desc,case_id desc,ordinal) from listed),'[]'::jsonb)) as result
from summary cross join projection
""")

GROUP_SQL = sql.SQL("""
, grouped as materialized (
  select min(g.value) as value,count(distinct (m.case_id,m.ordinal)) as count
  from matched m cross join lateral jsonb_array_elements_text(coalesce(m.document->%s::text,'[]'::jsonb)) g(value)
  where nullif(g.value,'') is not null group by lower(g.value)
), listed as (
  select value,count from grouped order by count desc,value limit 100
)
select to_jsonb(summary) || to_jsonb(projection) || jsonb_build_object('mode','groups','field',%s::text,
    'group_count',(select count(*) from grouped),
    'groups',coalesce((select jsonb_agg(to_jsonb(listed) order by count desc,value) from listed),'[]'::jsonb)) as result
from summary cross join projection
""")


def search_sql(workspace, query: Query):
    predicate, values = compile_filter(query.root)
    tail = GROUP_SQL if query.group else ROWS_SQL
    parameters = [workspace,*values]
    if query.group:
        parameters.extend([query.group,query.group])
    return BASE_SQL.format(predicate,tail), parameters
