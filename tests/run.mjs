/*
 * Тесты чистой логики Сквозняк: генерация PAC, сборка цепочки, локальный обход.
 *
 * Запуск:
 *   node tests/run.mjs
 *   deno run -A tests/run.mjs
 *
 * background.js — не модуль: он грузится сервис-воркером как есть. Поэтому
 * тест читает файл и исполняет его внутри new Function с заглушкой chrome,
 * а потом дёргает объявленные функции. Так проверяется ровно тот код,
 * который уезжает в расширение, без отдельной сборки.
 */
import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const source = await readFile(join(here, "..", "extension", "background.js"), "utf8");

function makeChrome() {
  const store = new Map();
  const keysOf = (keys) => {
    if (keys == null) return [...store.keys()];
    if (typeof keys === "string") return [keys];
    if (Array.isArray(keys)) return keys;
    return Object.keys(keys);
  };
  const area = {
    async get(keys) {
      const out = {};
      for (const k of keysOf(keys)) if (store.has(k)) out[k] = store.get(k);
      return out;
    },
    async set(obj) {
      for (const [k, v] of Object.entries(obj)) store.set(k, v);
    },
    async remove(keys) {
      for (const k of keysOf(keys)) store.delete(k);
    },
  };
  const noop = () => {};
  return {
    storage: { local: area, onChanged: { addListener: noop } },
    action: { setBadgeText: noop, setBadgeBackgroundColor: noop, setTitle: noop },
    alarms: { create: noop, onAlarm: { addListener: noop } },
    proxy: {
      settings: {
        get: async () => ({ value: { pacScript: { data: "" } }, levelOfControl: "controllable_by_this_extension" }),
        set: async () => {},
        clear: async () => {},
        onChange: { addListener: noop },
      },
    },
    runtime: {
      onMessage: { addListener: noop },
      onStartup: { addListener: noop },
      onInstalled: { addListener: noop },
      sendMessage: async () => {},
      getManifest: () => ({ version: "6.0.0" }),
    },
    tabs: { create: async () => {} },
  };
}

const factory = new Function(
  "chrome",
  "fetch",
  source +
    `
return {
  pacForChain, chainFromPac, chainFrom, chainWithLocal, localEntry, localAddr, localPort,
  localWanted, isLocalEntry, scoreOf, stripProto, targetDomains, DEFAULT_SETTINGS,
};`
);

const api = factory(
  makeChrome(),
  async () => {
    throw new Error("сеть в тестах отключена");
  }
);

let passed = 0;
let failed = 0;

function ok(name, cond, extra) {
  if (cond) {
    passed++;
    console.log(`  ok   ${name}`);
  } else {
    failed++;
    console.error(`  FAIL ${name}${extra ? ` — ${extra}` : ""}`);
  }
}

function eq(name, actual, expected) {
  ok(name, Object.is(actual, expected), `получено ${JSON.stringify(actual)}, ожидалось ${JSON.stringify(expected)}`);
}

const {
  pacForChain,
  chainFromPac,
  chainFrom,
  chainWithLocal,
  localEntry,
  localAddr,
  localPort,
  localWanted,
  isLocalEntry,
  scoreOf,
  targetDomains,
  DEFAULT_SETTINGS,
} = api;

console.log("PAC");

const pac = pacForChain(["1.2.3.4:8080"], ["youtube.com"]);
ok("HTTP-прокси попадает в PAC как PROXY", pac.includes("PROXY 1.2.3.4:8080"));
ok("остальное идёт напрямую", pac.includes("'DIRECT'"));
ok("домены из настроек попадают в условие", pac.includes("dnsDomainIs(host, 'youtube.com')"));
ok("SOCKS5 попадает в PAC как SOCKS5", pacForChain(["socks5://5.6.7.8:1080"], ["youtube.com"]).includes("SOCKS5 5.6.7.8:1080"));
ok("пустая цепочка — это DIRECT", pacForChain([], ["youtube.com"]).includes("return 'DIRECT'"));

console.log("Восстановление цепочки из PAC");

const restored = chainFromPac(pacForChain(["socks5://127.0.0.1:1080", "1.2.3.4:8080"], ["youtube.com"]));
eq("схема SOCKS5 не теряется", restored[0], "socks5://127.0.0.1:1080");
eq("HTTP-запись читается как есть", restored[1], "1.2.3.4:8080");
eq("чужой PAC не даёт цепочку", chainFromPac("function FindProxyForURL(url, host) { return 'DIRECT'; }").length, 0);

console.log("Цепочка пула");

const pool = [
  { addr: "9.9.9.9:80", proto: "http", ms: 300, vms: 300 },
  { addr: "1.1.1.1:80", proto: "http", ms: 100, vms: 100 },
  { addr: "5.5.5.5:80", proto: "http", ms: 200, vms: 200 },
  { addr: "7.7.7.7:80", proto: "http", ms: 250, vms: 250 },
];

eq("голова — самый быстрый", chainFrom(pool, { preferSocks: false })[0], "1.1.1.1:80");
eq("цепочка не длиннее трёх", chainFrom(pool, { preferSocks: false }).length, 3);

const mixed = [
  { addr: "1.1.1.1:80", proto: "http", ms: 100, vms: 100 },
  { addr: "2.2.2.2:1080", proto: "socks5", ms: 500, vms: 500 },
];
eq("preferSocks ставит SOCKS5 в голову", chainFrom(mixed, { preferSocks: true })[0], "socks5://2.2.2.2:1080");
eq("без preferSocks голова — быстрейший HTTP", chainFrom(mixed, { preferSocks: false })[0], "1.1.1.1:80");

console.log("Скоринг");

ok("быстрый прокси оценён лучше медленного", scoreOf({ ms: 100, vms: 100 }) < scoreOf({ ms: 500, vms: 500 }));
ok("провалы штрафуют", scoreOf({ ms: 100, vms: 100, fails: 2 }) > scoreOf({ ms: 100, vms: 100 }));

console.log("Локальный обход");

const s1080 = { localBypass: true, localPort: 1080 };
eq("адрес по умолчанию", localAddr(s1080), "127.0.0.1:1080");
eq("запись для PAC", localEntry(s1080), "socks5://127.0.0.1:1080");
eq("порт 0 откатывается к 1080", localPort({ localPort: 0 }), 1080);
eq("порт 70000 откатывается к 1080", localPort({ localPort: 70000 }), 1080);
eq("порт 1081 сохраняется", localPort({ localPort: 1081 }), 1081);
eq("строка «1081» приводится к числу", localPort({ localPort: "1081" }), 1081);
eq("isLocalEntry узнаёт свою запись", isLocalEntry("socks5://127.0.0.1:1080", s1080), true);
eq("isLocalEntry не путает чужой порт", isLocalEntry("socks5://127.0.0.1:1081", s1080), false);
eq("по умолчанию локальный обход включён", localWanted(DEFAULT_SETTINGS), true);
eq("выключенный в настройках не трогаем", localWanted({ localBypass: false }), false);

console.log("Цепочка с локальным обходом");

const healthy = { ok: true, ms: 40, vms: 50 };
const withLocal = chainWithLocal(pool, s1080, healthy);
eq("локальный обход — голова", withLocal[0], "socks5://127.0.0.1:1080");
eq("в цепочке по-прежнему не больше трёх", withLocal.length, 3);
ok("локальный обход не дублируется", withLocal.filter((e) => e === "socks5://127.0.0.1:1080").length === 1);

const deadLocal = { ok: false, error: "нет соединения" };
eq("мёртвый локальный обход не попадает в цепочку", chainWithLocal(pool, s1080, deadLocal)[0], "1.1.1.1:80");
eq("без локального цепочка равна пулу", JSON.stringify(chainWithLocal(pool, s1080, null)), JSON.stringify(chainFrom(pool, s1080)));
eq("выключенный локальный не попадает даже рабочим", chainWithLocal(pool, { localBypass: false }, healthy)[0], "1.1.1.1:80");

console.log("Домены");

const domains = targetDomains({ customDomains: ["example.com"], blacklist: ["ytimg.com"] });
ok("свой домен добавляется", domains.includes("example.com"));
ok("исключённый домен убирается", !domains.includes("ytimg.com"));

console.log(`\n${passed} ok, ${failed} failed`);
if (failed) {
  if (globalThis.Deno) Deno.exit(1);
  else process.exit(1);
}
