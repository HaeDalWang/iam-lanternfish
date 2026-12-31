// 화면·터미널·결과 파일의 문구. 한국어와 영어를 text.json 하나에 둔다.
import { readFileSync } from 'node:fs'

export const TEXT = JSON.parse(readFileSync(new URL('./text.json', import.meta.url), 'utf8'))
export const LANGS = ['ko', 'en']
/** {n}은 값으로, {n|step|steps}는 n이 1인지에 따라 바꾼다. view.html에도 같은 함수가 있다. */
const fill = (template, params, lang) => template.replace(/\{(\w+)(?:\|([^|}]*)\|([^}]*))?\}/g, (_, k, one, many) =>
  one === undefined ? params[k]?.[lang] ?? params[k] : params[k] === 1 ? one : many)
const inEach = (make) => Object.fromEntries(LANGS.map((lang) => [lang, make(lang)]))

/** 문구 하나를 두 언어로. 값에 두 언어 문구를 넣어도 된다. */
export const say = (key, params = {}) => inEach((lang) => fill(TEXT[key][lang], params, lang))
/** 이름이나 AWS 오류처럼 번역하지 않는 글자 */
export const asIs = (text) => inEach(() => text)
export const joined = (parts, separator) => inEach((lang) => parts.map((p) => p[lang] ?? p).join(separator))
