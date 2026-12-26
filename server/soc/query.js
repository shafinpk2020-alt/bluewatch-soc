'use strict';

const { fail } = require('../utils/validate');

/*
 * Hunting query language, compiled to parameterized SQL. Field names come from this whitelist and values are always bound.
 *   src_ip:10.0.0.5 AND (outcome:failure OR severity>=high) AND NOT username:svc-* AND "union select"
 */
const TEXT = ['source_type', 'category', 'action', 'outcome', 'src_ip', 'dst_ip', 'protocol', 'username', 'hostname', 'process_name', 'command_line', 'parent_process', 'file_path', 'file_hash', 'domain', 'url', 'http_method', 'user_agent', 'country', 'event_code', 'message', 'raw', 'data_origin', 'event_uid'];
const NUMBER = ['src_port', 'dst_port', 'http_status', 'bytes_out'];
const ALIASES = { user: 'username', host: 'hostname', source: 'source_type', process: 'process_name', cmd: 'command_line', hash: 'file_hash', port: 'dst_port', status: 'http_status', origin: 'data_origin', event_type: 'action', type: 'action' };
const FIELDS = [...TEXT, ...NUMBER, 'severity', 'ip', 'event_time'];
const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const RANK_SQL = "CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END";
const like = (v) => v.replace(/[\\%_]/g, (c) => `\\${c}`).replaceAll('*', '%');

function tokenize(text) {
  const tokens = [];
  const re = /\s*(?:(\()|(\))|([a-z_]+)(>=|<=|!=|:|=|>|<)(?:"((?:[^"\\]|\\.)*)"|([^\s()]+))|"((?:[^"\\]|\\.)*)"|([^\s()]+))/iy;
  let at = 0;
  while (at < text.trimEnd().length) {
    re.lastIndex = at;
    const m = re.exec(text);
    if (!m) fail(`The query could not be read near "${text.slice(at, at + 20)}".`);
    at = re.lastIndex;
    if (m[1]) tokens.push({ t: '(' });
    else if (m[2]) tokens.push({ t: ')' });
    else if (m[3]) {
      const field = ALIASES[m[3].toLowerCase()] || m[3].toLowerCase();
      if (!FIELDS.includes(field)) fail(`Unknown field "${m[3]}". Fields: ${FIELDS.join(', ')}.`);
      tokens.push({ t: 'cmp', field, op: m[4] === '=' ? ':' : m[4], value: (m[5] ?? m[6]).replace(/\\"/g, '"'), quoted: m[5] !== undefined });
    } else if (m[7] !== undefined) tokens.push({ t: 'text', value: m[7].replace(/\\"/g, '"') });
    else if (/^(AND|OR|NOT)$/i.test(m[8])) tokens.push({ t: m[8].toUpperCase() });
    else tokens.push({ t: 'text', value: m[8] });
    if (tokens.length > 120) fail('The query is too long.');
  }
  return tokens;
}
function comparison({ field, op, value }, params) {
  const bind = (v) => { params.push(v); return '?'; };
  if (field === 'severity') {
    const rank = RANK[value.toLowerCase()];
    if (rank === undefined) fail('Severity must be info, low, medium, high or critical.');
    return `${RANK_SQL} ${{ ':': '=', '!=': '<>' }[op] || op} ${bind(rank)}`;
  }
  if (NUMBER.includes(field)) {
    if (!/^\d{1,15}$/.test(value)) fail(`${field} needs a number.`);
    return `(${field} IS NOT NULL AND ${field} ${{ ':': '=', '!=': '<>' }[op] || op} ${bind(Number(value))})`;
  }
  if (field === 'event_time') {
    if (!/^\d{4}-\d\d-\d\d([ T]\d\d:\d\d(:\d\d)?)?$/.test(value)) fail('event_time needs YYYY-MM-DD or YYYY-MM-DDTHH:MM:SS (UTC).');
    if (op === ':') return `event_time LIKE ${bind(`${value.replace('T', ' ')}%`)}`;
    return `event_time ${op === '!=' ? '<>' : op} ${bind(value.replace('T', ' '))}`;
  }
  if (![':', '!='].includes(op)) fail(`${field} supports ":" and "!=" only.`);
  const test = (column) => (value === '*' ? `${column} IS NOT NULL` : value.includes('*') || ['message', 'raw', 'command_line', 'url', 'user_agent'].includes(column) ? `COALESCE(${column},'') LIKE ${bind(value.includes('*') ? like(value) : `%${like(value)}%`)} ESCAPE '\\'` : `COALESCE(${column},'')=${bind(value)} COLLATE NOCASE`);
  const sql = field === 'ip' ? `(${test('src_ip')} OR ${test('dst_ip')})` : test(field);
  return op === '!=' ? `NOT (${sql})` : sql;
}
/** Returns { sql, params }. An empty query matches everything. */
function compile(text) {
  const source = String(text || '').trim();
  if (source.length > 1000) fail('The query must be 1000 characters or fewer.');
  if (!source || source === '*') return { sql: '1=1', params: [] };
  const tokens = tokenize(source), params = [];
  let i = 0, depth = 0;
  const peek = () => tokens[i]?.t;
  const or = () => { let left = and(); while (peek() === 'OR') { i += 1; left = `(${left} OR ${and()})`; } return left; };
  const and = () => { let left = not(); while (peek() && peek() !== 'OR' && peek() !== ')') { if (peek() === 'AND') i += 1; left = `(${left} AND ${not()})`; } return left; };
  const not = () => { if (peek() === 'NOT') { i += 1; return `NOT (${not()})`; } return atom(); };
  const atom = () => {
    const token = tokens[i]; i += 1;
    if (!token) fail('The query ends too early.');
    if (token.t === '(') {
      if ((depth += 1) > 20) fail('The query is nested too deeply.');
      const inner = or();
      if (peek() !== ')') fail('A closing parenthesis is missing.');
      i += 1; depth -= 1; return `(${inner})`;
    }
    if (token.t === 'cmp') return comparison(token, params);
    if (token.t === 'text') { const v = `%${like(token.value)}%`; params.push(v, v); return "(COALESCE(message,'') LIKE ? ESCAPE '\\' OR COALESCE(raw,'') LIKE ? ESCAPE '\\')"; }
    return fail(`Unexpected ${token.t} in the query.`);
  };
  const sql = or();
  if (i < tokens.length) fail('There is an extra closing parenthesis.');
  return { sql, params };
}
module.exports = { compile, FIELDS, GROUPABLE: [...TEXT.filter((f) => !['message', 'raw', 'event_uid'].includes(f)), 'dst_port', 'http_status', 'severity'] };
