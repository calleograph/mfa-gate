// Проверка английского интерфейса кабинета: у каждой русской строки из исходников есть перевод.
// Запуск: node server/tests/js/i18n_check.mjs (код выхода 1, если что-то не покрыто). Вызывается из pytest.
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { DICT, PATTERNS, ERR_EN, translate } from '../../web/assets/js/i18n.js';

const JS = resolve(dirname(fileURLToPath(import.meta.url)), '../../web/assets/js');
const CYR = /[А-Яа-яЁё]/;
// «доб» — разделитель в номере телефона (ui.js), строка кода, а не текст интерфейса
const NOT_TEXT = new Set(['доб']);

// Строки и куски шаблонов из JS-кода (комментарии пропускаются; регулярные выражения с кавычками не поддерживаются)
export function literals(src, base = 1) {
  const out = [];
  let i = 0, line = base;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    if (c === '\n') { line++; i++; continue; }
    if (c === '/' && src[i + 1] === '/') { while (i < n && src[i] !== '\n') i++; continue; }
    if (c === '/' && src[i + 1] === '*') {
      const e = src.indexOf('*/', i + 2), end = e < 0 ? n : e + 2;
      line += src.slice(i, end).split('\n').length - 1; i = end; continue;
    }
    if (c === "'" || c === '"') {
      let j = i + 1, s = '';
      while (j < n && src[j] !== c && src[j] !== '\n') {
        if (src[j] === '\\') { s += src[j + 1]; j += 2; } else { s += src[j]; j++; }
      }
      out.push({ text: s, line });
      i = j + 1; continue;
    }
    if (c === '`') {
      let j = i + 1, s = '', startLine = line;
      while (j < n && src[j] !== '`') {
        if (src[j] === '\\') { s += src[j + 1]; j += 2; continue; }
        if (src[j] === '$' && src[j + 1] === '{') {
          out.push({ text: s, line: startLine });
          s = '';
          let d = 1, k = j + 2;
          while (k < n && d > 0) { if (src[k] === '{') d++; else if (src[k] === '}') d--; k++; }
          const expr = src.slice(j + 2, k - 1);
          out.push(...literals(expr, line));
          line += expr.split('\n').length - 1;
          j = k; startLine = line; continue;
        }
        if (src[j] === '\n') line++;
        s += src[j]; j++;
      }
      out.push({ text: s, line: startLine });
      i = j + 1; continue;
    }
    i++;
  }
  return out;
}

// Только объявления с этими именами из labels.js: остальное там — подписи панели
const LABEL_BLOCKS = ['REQUEST_STATUS', 'CHANNEL', 'MESSENGER', 'METHOD'];
function labelBlocks(src) {
  const lines = src.split('\n');
  const keep = [];
  let on = false;
  for (const l of lines) {
    if (l.startsWith('export ')) on = LABEL_BLOCKS.some((name) => new RegExp(`^export const ${name}\\b`).test(l));
    if (on) keep.push(l);
  }
  return keep.join('\n');
}

// Исходники, чьи русские строки видит кабинет
export function sources() {
  const read = (f) => readFileSync(resolve(JS, f), 'utf8');
  return [
    ['portal.js', read('portal.js')], ['api.js', read('api.js')], ['ui.js', read('ui.js')],
    ['desk.js', read('desk.js')], ['keys.js', read('keys.js')], ['labels.js', labelBlocks(read('labels.js'))],
  ];
}

// Фрагмент считается покрытым, если это ключ словаря или он встречается в тексте шаблона (регулярного выражения)
const patternText = PATTERNS.map(([re]) => re.source.replace(/\\(.)/g, '$1')).join('\n');
export function missing(srcs = sources()) {
  const bad = new Map();
  for (const [file, src] of srcs) {
    for (const { text, line } of literals(src)) {
      const t = text.trim();
      if (!CYR.test(t) || NOT_TEXT.has(t) || Object.hasOwn(DICT, t) || patternText.includes(t)) continue;
      if (!bad.has(t)) bad.set(t, `${file}:${line}`);
    }
  }
  return bad;
}

// Поведение: перевод и ошибки по коду
const SAMPLES = [
  ['Закрыть', 'Close'],
  ['  Назад  ', '  Back  '],
  ['Вход на «Школа»', 'Sign in to “Школа”'],
  ['Осталось 2 кода. Каждый открывает этот кабинет один раз, если телефона нет под рукой.', 'Left: 2 backup codes. Each one opens this account once, when the phone is not at hand.'],
  ['Осталось 1 код. Каждый открывает этот кабинет один раз, если телефона нет под рукой.', 'Left: 1 backup code. Each one opens this account once, when the phone is not at hand.'],
  ['Соединение прервано (код 1011).', 'Connection lost (code 1011).'],
  ['Минимум 8 символов', 'At least 8 characters'],
];
export function selfCheck() {
  const problems = [];
  for (const [ru, en] of SAMPLES) {
    const got = translate(ru, 'en');
    if (got !== en) problems.push(`translate(${JSON.stringify(ru)}) = ${JSON.stringify(got)}, ждали ${JSON.stringify(en)}`);
    if (translate(ru, 'ru') !== ru) problems.push(`translate(ru) меняет строку ${JSON.stringify(ru)}`);
  }
  for (const [code, text] of Object.entries(ERR_EN)) if (/[А-Яа-яЁё]/.test(text)) problems.push(`ERR_EN.${code} содержит русский текст`);
  return problems;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const bad = missing();
  const problems = selfCheck();
  for (const [text, where] of bad) console.log(`нет перевода: ${where}  ${JSON.stringify(text)}`);
  for (const p of problems) console.log(`проверка: ${p}`);
  const ok = bad.size === 0 && problems.length === 0;
  console.log(ok ? 'i18n: все строки кабинета переведены' : `i18n: не переведено ${bad.size}, проверок с ошибкой ${problems.length}`);
  process.exit(ok ? 0 : 1);
}
