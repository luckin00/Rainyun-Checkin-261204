#!/usr/bin/env node
/* -------------------------------------------------------------------------
 *  项目名称：雨云（每日签到 · 积分任务）
 *  脚本文件：rainyun_signin.js
 *  更新说明：
 *    2026-11-09  Mist  仓库首发：HTTP 登录 + 腾讯 TCaptcha 点选识别
 *    2026-12-01  Mist  v2.0 站点改用自建 Cap.js 人机验证，改为浏览器主链路
 *    2026-12-11  Mist  v2.1 定位到 robo 判定真因是「UA 声称 Windows 而实际 Linux」，
 *                     改为不覆盖 UA + 有头 Chromium(Xvfb) + 关 stealth 补丁；redeem 200 实测通过
 * -------------------------------------------------------------------------
 *    2026-12-11  GitHub Actions 适配：Secrets 多账号 + 完整 Chrome headless
 *  Author : Mist
 *  声明   : 仅供个人学习与技术研究，仅用于自己有权操作的账号，风险自负
 * -------------------------------------------------------------------------
 *  cron "10 0 * * *" rainyun_signin.js
 *  new Env('雨云（签到）');
 * -------------------------------------------------------------------------
 *
 *  【为什么必须是浏览器】
 *   站点已彻底移除腾讯 TCaptcha（aid 2039519451），换成自建 Cap.js：
 *     POST https://cap.rainyun.cn/<sitekey>/challenge
 *       → 4 × hashwx 工作量证明 + 1 × instrumentation 浏览器指纹采集
 *     POST .../redeem 换 cap_token → 随签到请求一起提交
 *   服务端对「每日签到」始终强制 cap_token，已签到也会先回 400 code=10004，
 *   状态以任务 Status / 页面文案为准。纯 HTTP 提交必被 10004 拦。
 *
 *   【2026-12-11 的坑】
 *   Cap.js 的 instrumentation 会核对「页面与 Web Worker 对设备的说法是否一致」。
 *   UA 写 Windows 而运行环境是 Linux —— 这一条直接判 automated_browser_detected。
 *   修法：不覆盖 UA（用浏览器真实值）+ 有头 Chromium（Xvfb 虚拟屏）+ 关掉 stealth 补丁。
 *   反直觉的点：指纹补丁打得越多越容易被判，官方会检测补丁痕迹。
 *
 *  【依赖】node >= 18 + puppeteer-core（青龙 dep_cache 自带）+ 完整 Chromium
 *          不再需要 python / ddddocr / 图像识别
 */
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const https = require('https');
const cp = require('child_process');
const { pathToFileURL } = require('url');

const API = 'https://api.v2.rainyun.com';
const ORIGIN = 'https://app.rainyun.com';
const UA = process.env.rainyun_ua || '';   // 默认不覆盖：UA 与真实平台不一致会被 Cap.js 的 Worker 一致性检查抓到
const TASK_NAME = '每日签到';
const TMP = path.join(os.homedir() || '/tmp', '.ry_signin');

const C = { r: '\x1b[31m', g: '\x1b[32m', y: '\x1b[33m', b: '\x1b[36m', d: '\x1b[90m', x: '\x1b[0m' };
const ts = () => { const d = new Date(); const p = (n) => String(n).padStart(2, '0'); return p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds()); };
const log = (...a) => console.log('[' + ts() + '] ' + a.join(' '));
const ok = (...a) => log(C.g + '✅ ' + a.join(' ') + C.x);
const warn = (...a) => log(C.y + '⚠️  ' + a.join(' ') + C.x);
const err = (...a) => log(C.r + '❌ ' + a.join(' ') + C.x);
const info = (...a) => log(C.b + 'ℹ️  ' + a.join(' ') + C.x);
const dbg = (...a) => { if (env('rainyun_debug') === '1' || env('RY_DEBUG') === '1') log(C.d + '[dbg] ' + a.join(' ') + C.x); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function env(k, d) { const v = process.env[k]; return v === undefined || v === '' ? d : v; }
const mask = (s) => String(s).replace(/^(\d{3})\d{4}(\d{4})$/, '$1****$2');

function parseAccounts() {
  const out = [];
  // ① 青龙/通用格式：rainyun_account = "账号#密码"，多账号用换行/&/; 分隔
  const raw = env('rainyun_account', '') || env('RAINYUN_ACCOUNT', '');
  if (raw) {
    for (const line of raw.split(/[\n&;]+/)) {
      const s = line.trim();
      if (!s) continue;
      const i = s.indexOf('#');
      if (i < 0) { if (s) out.push({ user: s, pass: '' }); }
      else out.push({ user: s.slice(0, i).trim(), pass: s.slice(i + 1).trim() });
    }
  }
  // ② GitHub Actions Secrets 格式：RAINYUN_USER / RAINYUN_PWD，
  //    第二账号 RAINYUN_USER_2 / RAINYUN_PWD_2（最多 10 个）
  if (!out.length) {
    const singles = [
      [env('RAINYUN_USER'), env('RAINYUN_PWD')],
      [env('RAINYUN_USER_1'), env('RAINYUN_PWD_1')],
    ];
    for (const [u, p] of singles) if (u && p) out.push({ user: String(u).trim(), pass: String(p).trim() });
    for (let i = 2; i <= 10; i++) {
      const u = env('RAINYUN_USER_' + i), p = env('RAINYUN_PWD_' + i);
      if (u && p) out.push({ user: String(u).trim(), pass: String(p).trim() });
    }
  }
  // 去重（同一账号别跑两遍）
  const seen = new Set();
  return out.filter((a) => {
    if (!a.user || !a.pass) return false;
    const k = a.user + '|' + a.pass;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}
// 通知：只要有任一推送渠道的 key 就开启；也兼容青龙的 rainyun_push 开关
const PUSH = !!(env('rainyun_push', '') || env('RAINYUN_PUSH', '')
  || env('PUSH_KEY', '') || env('QYWX_KEY', '') || env('TG_BOT_TOKEN', ''));
const REWARD = String(env('rainyun_reward', '500')).toLowerCase() === 'ticket' ? 'ticket' : '500';

// 内置 HTTP 推送（不依赖 sendNotify.js —— GitHub Actions 上没那个文件）
function httpPost(url, bodyJson, contentType) {
  return new Promise((resolve) => {
    try {
      const u = new URL(url);
      const req = https.request({
        hostname: u.hostname, port: u.port || 443, path: u.pathname + u.search,
        method: 'POST',
        headers: { 'Content-Type': contentType || 'application/json', 'Content-Length': Buffer.byteLength(bodyJson) },
        timeout: 15000,
      }, (res) => {
        let buf = '';
        res.on('data', (d) => { buf += d; });
        res.on('end', () => resolve({ status: res.statusCode, body: buf.slice(0, 300) }));
      });
      req.on('error', (e) => resolve({ error: e.message }));
      req.on('timeout', () => { req.destroy(); resolve({ error: 'timeout' }); });
      req.write(bodyJson);
      req.end();
    } catch (e) { resolve({ error: e.message }); }
  });
}

async function doNotify(title, content) {
  const jobs = [];
  // 方糖 / Server酱（PUSH_KEY）
  const sk = env('PUSH_KEY', '');
  if (sk) {
    const num = /^sctp(\d+)t/.exec(sk);
    const url = num ? 'https://' + num[1] + '.push.ft07.com/send/' + sk + '.send'
      : 'https://sctapi.ftqq.com/' + sk + '.send';
    jobs.push(httpPost(url, JSON.stringify({ text: title, desp: content.replace(/\n/g, '\n\n') }))
      .then((r) => ('方糖 ' + (r.error ? '失败:' + r.error : 'status=' + r.status))));
  }
  // 企业微信机器人（QYWX_KEY）—— markdown，按 UTF-8 字节截断到 4096
  const qy = env('QYWX_KEY', '');
  if (qy) {
    let md = '**' + title + '**\n\n' + content;
    const clip = (s, n) => { const b = Buffer.from(s, 'utf8'); return b.length <= n ? s : b.slice(0, n).toString('utf8'); };
    if (Buffer.byteLength(md, 'utf8') > 4096) {
      const notice = '\n\n> …日志过长，已省略中间部分…\n\n';
      const budget = 4096 - Buffer.byteLength('**' + title + '**\n\n', 'utf8') - Buffer.byteLength(notice, 'utf8');
      md = '**' + title + '**\n\n' + clip(content.slice(0, Math.ceil(content.length / 3)), Math.floor(budget / 3))
        + notice + clip(content.slice(-Math.ceil(content.length / 3)), budget - Math.floor(budget / 3));
    }
    const origin = env('QYWX_ORIGIN', 'https://qyapi.weixin.qq.com');
    jobs.push(httpPost(origin + '/cgi-bin/webhook/send?key=' + qy,
      JSON.stringify({ msgtype: 'markdown', markdown: { content: md } }))
      .then((r) => ('企微 ' + (r.error ? '失败:' + r.error : r.body.slice(0, 80)))));
  }
  // 青龙 sendNotify.js（若有则兼容）
  if (!jobs.length) {
    try {
      const notify = require(resolveFile(['sendNotify.js']));
      await notify.sendNotify(title, content);
      return 'sendNotify.js';
    } catch (e) { return '无可用推送渠道：' + e.message; }
  }
  const res = await Promise.all(jobs);
  return res.join(' | ');
}

// ───────────────────────── 浏览器 ─────────────────────────
function findChrome() {
  // 完整 Chromium / Chrome 优先：headless-shell 缺 plugins、window.chrome、userAgentData 等特征，
  // 会被雨云 Cap.js 的 instrumentation 判为 automated_browser_detected。
  // 注意：青龙会预设 YZ_CHROME 指向 headless-shell，所以这里对 shell 只作兜底。
  // 显式指定优先（可强制用 headless-shell 换取速度）
  // CHROME_BIN 是 GitHub Actions setup-chrome 输出的完整 Chrome 路径，也放最前
  for (const c of [process.env.rainyun_chrome, process.env.RY_CHROME, process.env.CHROME_BIN]) {
    try { if (c && fs.existsSync(c)) return c; } catch (e) { }
  }
  const full = [
    '/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser',
    'C:/Program Files/Google/Chrome/Application/chrome.exe',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  ];
  const shell = [
    process.env.YZ_CHROME, process.env.CHROME_PATH, process.env.PUPPETEER_EXECUTABLE_PATH,
    '/ql/scripts/chrome/chrome-headless-shell-linux64/chrome-headless-shell',
  ];
  for (const c of full) { try { if (c && fs.existsSync(c) && !/headless-shell/i.test(c)) return c; } catch (e) { } }
  for (const c of shell) { try { if (c && fs.existsSync(c)) return c; } catch (e) { } }
  return null;
}
function resolveFile(names) {
  const dirs = [__dirname, path.join(__dirname, '..', '主脚本'), path.join(__dirname, '..', '附带脚本'),
    '/ql/data/scripts', '/ql/scripts', process.cwd()];
  for (const n of names) {
    if (path.isAbsolute(n) && fs.existsSync(n)) return n;
    for (const d of dirs) { try { const p = path.join(d, n); if (fs.existsSync(p)) return p; } catch (e) { } }
  }
  return null;
}

// puppeteer-core 加载器：v23+ 起是纯 ESM 包，require() 会抛 ERR_REQUIRE_ESM，
// 必须走动态 import()。老版本 CJS 也能被 import() 正常加载（default 即 module.exports）。
async function loadPuppeteer() {
  let lastErr = null;

  const importEntry = async (file) => {
    const mod = await import(pathToFileURL(file).href);
    const api = (mod.default && (mod.default.launch || mod.default.connect)) ? mod.default
      : (mod.launch ? mod : mod.default);
    if (!api || typeof api.launch !== 'function') throw new Error('模块导出中没有 launch()：' + file);
    return api;
  };

  const resolveEntry = (baseDir) => {
    try { return require.resolve('puppeteer-core', { paths: [baseDir] }); } catch (e) { }
    const nm = path.basename(baseDir) === 'node_modules' ? baseDir : path.join(baseDir, 'node_modules');
    const pkgDir = path.join(nm, 'puppeteer-core');
    try {
      const pj = JSON.parse(fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8'));
      let rel = pj.module || pj.main;
      const ex = pj.exports;
      if (ex) {
        const dot = ex['.'] || ex;
        if (typeof dot === 'string') rel = dot;
        else if (dot.import) rel = dot.import;
        else if (dot.default) rel = typeof dot.default === 'string' ? dot.default : (dot.default.import || dot.default.default);
      }
      if (rel) {
        const f = path.resolve(pkgDir, String(rel).replace(/^\.\//, ''));
        if (fs.existsSync(f)) return f;
      }
    } catch (e) { }
    return null;
  };

  const tryLoad = async (baseDir, label) => {
    const entry = resolveEntry(baseDir);
    if (!entry) return null;
    try {
      const api = await importEntry(entry);
      dbg('puppeteer-core 已加载：' + label + ' → ' + entry);
      return api;
    } catch (e) { lastErr = e; dbg(label + ' 加载失败：' + e.message); return null; }
  };

  // ⓪ 手动指定路径（排障通道）
  if (process.env.PUPPETEER_MODULE_PATH) {
    const p = process.env.PUPPETEER_MODULE_PATH;
    try {
      if (fs.existsSync(p) && fs.statSync(p).isFile()) return await importEntry(p);
      const api = await tryLoad(p, 'PUPPETEER_MODULE_PATH');
      if (api) return api;
    } catch (e) { lastErr = e; dbg('PUPPETEER_MODULE_PATH 失败：' + e.message); }
  }

  // ① 多候选目录：脚本同目录优先，再走青龙各版本依赖目录
  const home = os.homedir() || '/root';
  const dirs = [
    __dirname, path.join(__dirname, 'node_modules'),
    '/ql/data/dependencies', '/ql/data/dependencies/node_modules',
    '/ql/data', '/ql/data/node_modules',
    '/ql', '/ql/node_modules',
    '/ql/scripts', '/ql/scripts/node_modules',
    path.join(__dirname, '..'), path.join(__dirname, '..', 'node_modules'),
    home, path.join(home, 'node_modules'),
    '/usr/local/lib', '/usr/local/lib/node_modules',
    '/usr/lib', '/usr/lib/node_modules',
  ];
  // 青龙每个脚本仓库都是独立目录，动态列举 /ql/data/scripts 下所有子目录，避免写死仓库名
  for (const base of ['/ql/data/scripts', '/ql/scripts']) {
    try {
      for (const name of fs.readdirSync(base)) {
        const p = path.join(base, name);
        try { if (fs.statSync(p).isDirectory()) { dirs.push(p, path.join(p, 'node_modules')); } } catch (e) { }
      }
    } catch (e) { }
  }
  if (process.env.NODE_PATH) for (const d of process.env.NODE_PATH.split(path.delimiter)) if (d) dirs.push(d);
  try {
    const gr = cp.execFileSync(process.platform === 'win32' ? 'npm.cmd' : 'npm', ['root', '-g'],
      { encoding: 'utf8', timeout: 15000 }).trim();
    if (gr) { dirs.push(gr, path.dirname(gr)); }
  } catch (e) { }

  const seen = new Set();
  let tried = 0;
  for (const d of dirs) {
    if (seen.has(d)) continue;
    seen.add(d);
    tried++;
    const api = await tryLoad(d, d);
    if (api) return api;
  }
  dbg('puppeteer-core 未命中，已尝试 ' + tried + ' 个目录');

  // ② 兜底：自动装到脚本同目录（puppeteer-core 不下载浏览器，装得快）
  try {
    info('puppeteer-core 未加载成功，尝试自动安装到脚本目录…');
    const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
    cp.execFileSync(npm, ['install', 'puppeteer-core', '--no-save', '--no-audit', '--no-fund',
      '--registry=https://registry.npmmirror.com', '--prefix', __dirname],
      { stdio: 'ignore', timeout: 300000 });
    const api = await tryLoad(path.join(__dirname, 'node_modules'), '自动安装');
    if (api) return api;
  } catch (e) { lastErr = e; dbg('自动安装失败：' + (e && e.message)); }

  if (lastErr) dbg('最后一次加载错误：' + lastErr.message);
  return null;
}

// 页面内工具（puppeteer 序列化注入，可安全使用单引号）
function inPageModalText() {
  const m = document.querySelector('.daily-check-in') || document.querySelector('.modal.show');
  return m ? (m.innerText || '').replace(/\s+/g, ' ').trim() : '';
}
function inPageCardState() {
  const all = Array.prototype.slice.call(document.querySelectorAll('div,li,tr,section'));
  const cards = all.filter(function (e) {
    const t = e.textContent || '';
    return t.indexOf('每日签到') >= 0 && t.length < 260;
  });
  cards.sort(function (a, b) { return (a.textContent || '').length - (b.textContent || '').length; });
  const card = cards[0];
  if (!card) return { found: false };
  const txt = (card.textContent || '').replace(/\s+/g, ' ').trim();
  return {
    found: true, text: txt.slice(0, 120),
    done: /已完成|已领取|明天再来/.test(txt),
    badge: (function () {
      const c = Array.prototype.slice.call(card.querySelectorAll('span,a,button'));
      for (let i = 0; i < c.length; i++) {
        const t = (c[i].textContent || '').trim();
        if (t === '去签到' || t === '签到' || t === '领取奖励' || t === '立即签到') {
          const r = c[i].getBoundingClientRect();
          if (r.width > 5 && r.height > 5) return [r.left + r.width / 2, r.top + r.height / 2, t];
        }
      }
      return null;
    })(),
  };
}
function inPageRewardOption(kind) {
  const btns = Array.prototype.slice.call(document.querySelectorAll('.daily-check-in__reward'));
  const want = kind === 'ticket' ? /抽奖券/ : /积分/;
  const el = btns.filter(function (b) { return want.test(b.textContent || ''); })[0] || btns[0];
  if (!el) return null;
  const r = el.getBoundingClientRect();
  return [r.left + r.width / 2, r.top + r.height / 2];
}
function inPageCapWidgetBox() {
  const w = document.querySelector('cap-widget');
  if (!w) return null;
  const r = w.getBoundingClientRect();
  if (r.width < 5 || r.height < 5) return null;
  return [r.left + r.width / 2, r.top + r.height / 2];
}
function inPagePoints() {
  const t = document.body.innerText || '';
  const m = t.match(/积分[\s\S]{0,20}?([\d,]{2,})\s*分/);
  return m ? Number(m[1].replace(/,/g, '')) : null;
}

/**
 * 反自动化检测补丁：在页面任何脚本执行前生效。
 * 针对雨云 Cap.js instrumentation 实际会读的字段做对齐：
 *   navigator.webdriver / plugins / mimeTypes / languages / hardwareConcurrency / deviceMemory /
 *   userAgentData.brands / window.chrome / Notification.permission / WebGL UNMASKED_* / screen
 */
function stealthPatch() {
  // 指纹补全 v3：只补「headless 缺失的静态特征」，绝不重写 Function.prototype.toString
  //（Cap.js 的 toStringProxy 检测专盯原生函数被替换的痕迹，之前那版就是栽在这）
  // navigator.webdriver 不做任何覆盖：启动参数已让它为 false，覆盖成 undefined 会被判为异常
  try { Object.defineProperty(navigator, 'platform', { configurable: true, get: function () { return 'Win32'; } }); } catch (e) { }
  try { Object.defineProperty(navigator, 'languages', { configurable: true, get: function () { return ['zh-CN', 'zh', 'en-US', 'en']; } }); } catch (e) { }
  try { Object.defineProperty(navigator, 'hardwareConcurrency', { configurable: true, get: function () { return 8; } }); } catch (e) { }
  try { Object.defineProperty(navigator, 'deviceMemory', { configurable: true, get: function () { return 8; } }); } catch (e) { }

  // plugins / mimeTypes：headless-shell 是 0，真实 Chrome 是 5/2
  try {
    var names = [
      ['PDF Viewer', 'internal-pdf-viewer', 'Portable Document Format'],
      ['Chrome PDF Viewer', 'internal-pdf-viewer', 'Portable Document Format'],
      ['Chromium PDF Viewer', 'internal-pdf-viewer', 'Portable Document Format'],
      ['Microsoft Edge PDF Viewer', 'internal-pdf-viewer', 'Portable Document Format'],
      ['WebKit built-in PDF', 'internal-pdf-viewer', 'Portable Document Format']
    ];
    var arr = Object.create(PluginArray.prototype);
    names.forEach(function (n, i) {
      var p = Object.create(Plugin.prototype);
      Object.defineProperties(p, {
        name: { value: n[0], enumerable: true },
        filename: { value: n[1], enumerable: true },
        description: { value: n[2], enumerable: true },
        length: { value: 0, enumerable: true }
      });
      Object.defineProperty(arr, i, { value: p, enumerable: true });
      Object.defineProperty(arr, n[0], { value: p, enumerable: false });
    });
    Object.defineProperty(arr, 'length', { value: names.length });
    Object.defineProperty(arr, 'item', { value: function (i) { return this[i] || null; } });
    Object.defineProperty(arr, 'namedItem', { value: function (n) { return this[n] || null; } });
    Object.defineProperty(arr, 'refresh', { value: function () { } });
    Object.defineProperty(navigator, 'plugins', { configurable: true, get: function () { return arr; } });
    var mimes = Object.create(MimeTypeArray.prototype);
    Object.defineProperty(mimes, 'length', { value: 2 });
    Object.defineProperty(mimes, 'item', { value: function () { return null; } });
    Object.defineProperty(mimes, 'namedItem', { value: function () { return null; } });
    Object.defineProperty(navigator, 'mimeTypes', { configurable: true, get: function () { return mimes; } });
  } catch (e) { }

  try {
    if (!window.chrome) window.chrome = {};
    if (!window.chrome.runtime) window.chrome.runtime = {};
    if (!window.chrome.app) window.chrome.app = { isInstalled: false };
    if (!window.chrome.csi) window.chrome.csi = function () { return {}; };
    if (!window.chrome.loadTimes) window.chrome.loadTimes = function () { return {}; };
  } catch (e) { }

  try {
    var brands = [
      { brand: 'Chromium', version: '139' },
      { brand: 'Google Chrome', version: '139' },
      { brand: 'Not=A?Brand', version: '24' }
    ];
    var uad = {
      brands: brands, mobile: false, platform: 'Windows',
      getHighEntropyValues: function () {
        return Promise.resolve({
          architecture: 'x86', bitness: '64', brands: brands, mobile: false, model: '',
          platform: 'Windows', platformVersion: '10.0.0', uaFullVersion: '139.0.0.0', wow64: false
        });
      },
      toJSON: function () { return { brands: brands, mobile: false, platform: 'Windows' }; }
    };
    Object.defineProperty(navigator, 'userAgentData', { configurable: true, get: function () { return uad; } });
  } catch (e) { }

  try {
    if (typeof Notification !== 'undefined' && Notification.permission === 'denied') {
      Object.defineProperty(Notification, 'permission', { configurable: true, get: function () { return 'default'; } });
    }
  } catch (e) { }

  try {
    var sd = { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelDepth: 24 };
    Object.keys(sd).forEach(function (k) {
      Object.defineProperty(screen, k, { configurable: true, get: function () { return sd[k]; } });
    });
  } catch (e) { }
}

let XVFB_PROC = null;

/** 读容器可用内存（MB）；非 Linux 返回 null */
function memAvailableMB() {
  try {
    const t = fs.readFileSync('/proc/meminfo', 'utf8');
    const m = t.match(/MemAvailable:\s+(\d+)/);
    return m ? Math.round(Number(m[1]) / 1024) : null;
  } catch (e) { return null; }
}
/** 没有 DISPLAY 时启一个 Xvfb 虚拟屏，让 Chrome 以「有头」模式跑（能大幅降低无头特征） */
async function ensureXvfb() {
  if (process.env.DISPLAY) return true;
  const bin = '/usr/bin/Xvfb';
  let has = false;
  try { has = fs.existsSync(bin); } catch (e) { has = false; }
  if (!has) {
    // 容器换代后可能没有 Xvfb：best-effort 装一下（失败就退回无头，不影响其它流程）
    try {
      const { spawnSync } = require('child_process');
      warn('未检测到 Xvfb，尝试自动安装（apt-get）…');
      spawnSync('bash', ['-lc', 'apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq xvfb >/dev/null 2>&1'], { timeout: 180000 });
      has = fs.existsSync(bin);
      if (has) ok('Xvfb 安装完成');
    } catch (e) { }
  }
  if (!has) { warn('Xvfb 不可用，退回无头模式（通过率会明显下降）'); return false; }
  try {
    const { spawn } = require('child_process');
    XVFB_PROC = spawn(bin, [':99', '-screen', '0', '1366x900x24', '-nolisten', 'tcp'], { stdio: 'ignore' });
    process.env.DISPLAY = ':99';
    await sleep(1500);
    return true;
  } catch (e) { return false; }
}
function stopXvfb() {
  try { if (XVFB_PROC) XVFB_PROC.kill('SIGKILL'); } catch (e) { }
  XVFB_PROC = null;
}

/** 拟人化：先热身（移动 + 滚动 + 聚焦），再带抖动地移到目标并点击 */
async function humanWarmup(page) {
  try {
    const vp = page.viewport() || { width: 1366, height: 900 };
    for (let i = 0; i < 6; i++) {
      await page.mouse.move(
        100 + Math.random() * (vp.width - 200),
        120 + Math.random() * (vp.height - 240),
        { steps: 6 + Math.floor(Math.random() * 6) }
      );
      await sleep(80 + Math.random() * 160);
    }
    await page.mouse.wheel({ deltaY: 120 + Math.random() * 200 });
    await sleep(220 + Math.random() * 200);
    await page.mouse.wheel({ deltaY: -(80 + Math.random() * 160) });
    await sleep(180 + Math.random() * 200);
  } catch (e) { }
}
async function humanClick(page, x, y) {
  try {
    const vp = page.viewport() || { width: 1366, height: 900 };
    // 从随机起点沿曲线靠近
    let cx = x + (Math.random() * 2 - 1) * 260;
    let cy = y + (Math.random() * 2 - 1) * 180;
    cx = Math.max(8, Math.min(vp.width - 8, cx));
    cy = Math.max(8, Math.min(vp.height - 8, cy));
    const steps = 18 + Math.floor(Math.random() * 10);
    for (let i = 1; i <= steps; i++) {
      const t = i / steps;
      const ease = t * t * (3 - 2 * t);
      const jx = (Math.random() * 2 - 1) * 2.5;
      const jy = (Math.random() * 2 - 1) * 2.5;
      await page.mouse.move(cx + (x - cx) * ease + jx, cy + (y - cy) * ease + jy, { steps: 1 });
      await sleep(12 + Math.random() * 22);
    }
    await sleep(120 + Math.random() * 180);
    await page.mouse.down();
    await sleep(40 + Math.random() * 60);
    await page.mouse.up();
  } catch (e) {
    try { await page.mouse.click(x, y); } catch (e2) { }
  }
}

let BROWSE = { browser: null, page: null, loggedAs: null, acc: null };

async function launch() {
  const bin = findChrome();
  if (!bin) throw new Error('未找到 chrome / chrome-headless-shell');
  const puppeteer = await loadPuppeteer();
  if (!puppeteer) throw new Error(
    'puppeteer-core 加载失败（已尝试动态 import + 多路径）。开 rainyun_debug=1 看 [dbg] 详情；' +
    '若报 ERR_REQUIRE_ESM 请确认脚本已更新到最新版；Node 需 >= 18。'
  );
  // 内存守卫：青龙常见 1.7G 小机器，一个有头 Chromium 峰值可达 ~950MB，
  // 与其它 cron 并发时可能触发 OOM（被杀的往往是青龙本体）。
  const needMB = Number(env('rainyun_min_free_mb', '420'));
  const freeMB = memAvailableMB();
  if (freeMB !== null && freeMB < needMB) {
    warn('可用内存仅 ' + freeMB + 'MB（阈值 ' + needMB + 'MB），本次跳过浏览器以避免 OOM；可调小 rainyun_min_free_mb');
    return null;
  }
  dbg('可用内存 ' + (freeMB === null ? '未知' : freeMB + 'MB') + '，开始拉起浏览器');

  const isShell = /headless-shell/i.test(bin);
  // 有头优先：Xvfb 虚拟屏 + 完整 Chromium（无头特征最少）
  let headful = false;
  const hp = String(env('rainyun_headful', ''));
  if (hp === '1') headful = true;
  else if (hp === '0') headful = false;
  else headful = !isShell && (await ensureXvfb());
  if (headful && isShell) headful = false;   // shell 版本不支持有头

  const browser = await puppeteer.launch({
    executablePath: bin,
    headless: headful ? false : (isShell ? 'shell' : true),
    args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage',
      '--enable-unsafe-swiftshader',
      '--disable-blink-features=AutomationControlled',
      '--window-size=1366,900', '--lang=zh-CN,zh',
      '--no-first-run', '--no-default-browser-check'],
  });
  const page = await browser.newPage();
  if (UA) await page.setUserAgent(UA);
  await page.setViewport({ width: 1366, height: 900, deviceScaleFactor: 1 });
  // 关键：在页面脚本执行前注入反检测补丁（Cap.js instrumentation 会查这些）
  if (String(env('rainyun_stealth', '')) === '1') await page.evaluateOnNewDocument(stealthPatch);
  info('浏览器就绪：' + path.basename(bin) + (headful ? '（有头 + Xvfb）' : (isShell ? '（shell 无头）' : '（完整内核无头）')));
  return { browser, page, loggedAs: null, acc: null };
}
async function closeBrowser() {
  try { if (BROWSE.browser) await BROWSE.browser.close(); } catch (e) { }
  try { stopXvfb(); } catch (e) { }
  BROWSE = { browser: null, page: null, loggedAs: null, acc: null };
}

/**
 * 浏览器登录：在页面内直接 fetch /user/login。
 * 这样可以绕开「表单登录被风控 + 手动注入 cookie 因 Domain 不匹配而失效」两件事：
 *   - 服务端下发的是 Domain=rainyun.com（无前导点），puppeteer setCookie 写成 .rainyun.com 时
 *     携带的 Cookie 头与站点 SPA 的预期不一致，会拿到 30002 需要登录；
 *   - 交给浏览器自己接收 Set-Cookie，属性、jar、SPA 的 localStorage 全部自然对齐。
 */
async function browserLogin(acc) {
  const page = BROWSE.page;
  // 账号切换防护：清掉上一个账号残留的 cookie/localStorage，避免串号导致账号2登录失败。
  // 先访问域名拿到正确 origin 才能清该域的 cookie。
  try {
    await page.goto(ORIGIN + '/', { waitUntil: 'domcontentloaded', timeout: 120000 });
    const client = await page.createCDPSession();
    await client.send('Network.clearBrowserCookies');
    await client.send('Network.clearBrowserCache');
    await page.evaluate(function () { try { localStorage.clear(); sessionStorage.clear(); } catch (e) { } });
    dbg('已清除上一账号的 cookie/localStorage（防串号）');
  } catch (e) { dbg('清 cookie 失败（忽略）：' + e.message); }
  for (let i = 1; i <= 3; i++) {
    try {
      await page.goto(ORIGIN + '/', { waitUntil: 'domcontentloaded', timeout: 120000 });
      await sleep(1200);
      const r = await page.evaluate(async function (a) {
        const resp = await fetch('https://api.v2.rainyun.com/user/login', {
          method: 'POST', credentials: 'include',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ field: a.user, password: a.pass }),
        });
        let body = {};
        try { body = await resp.json(); } catch (e) { }
        let meStatus = 0;
        try {
          const m = await fetch('https://api.v2.rainyun.com/user/', { credentials: 'include' });
          meStatus = m.status;
        } catch (e) { }
        return { status: resp.status, code: body && body.code, message: body && body.message, me: meStatus };
      }, acc);
      dbg('页面内登录：' + JSON.stringify(r));
      if (Number(r.code) === 200 && Number(r.me) === 200) {
        ok('登录成功 ' + mask(acc.user));
        return true;
      }
      // 失败原因直接可见（不用开 debug），便于 Actions 日志定位账号2
      warn('登录失败 ' + mask(acc.user) + ' 第' + i + '次: code=' + r.code
        + ' status=' + r.status + ' me=' + r.me + ' msg=' + String(r.message || '').slice(0, 60));
      if (Number(r.code) === 10004) warn('登录触发人机验证（IP 风控），稍后重试');
      await sleep(8000 + i * 4000);
    } catch (e) { dbg('登录异常：' + e.message); await sleep(5000); }
  }
  return false;
}

/**
 * 走完签到 UI：点「去签到」→ 选奖励 → 等 Cap.js 自动完成 → 等结果
 */
async function browserSignin() {
  const page = BROWSE.page;
  const submitBodies = [];
  const onReq = (r) => {
    try {
      const u = r.url();
      if (r.method() === 'POST' && /api\.v2\.rainyun\.com\/user\/reward\/tasks/.test(u)) {
        submitBodies.push(String(r.postData() || ''));
        dbg('▶ POST reward/tasks ' + String(r.postData() || '').slice(0, 200));
      }
      if (/cap\.rainyun\.cn/.test(u) && r.method() !== 'OPTIONS') {
        const body = String(r.postData() || '');
        dbg('▶ ' + r.method() + ' ' + u.replace('https://cap.rainyun.cn', '') + ' len=' + body.length);
        if (/redeem/.test(u)) {
          try {
            const o = JSON.parse(body);
            dbg('   solutions=' + JSON.stringify((o.solutions || []).map(function (s) { return s && Object.keys(s)[0]; })));
            const ins = (o.solutions || []).filter(function (x) { return x && x.instr; })[0];
            if (ins) dbg('   instr 已生成(' + JSON.stringify(ins.instr).length + 'B)');
            else if (o.instr !== undefined) dbg('   instr 顶层');
            else dbg('   instr 缺失（服务端会按 blocked/timeout 处理）');
          } catch (e) { dbg('   body 解析失败'); }
        }
      }
      if (/cap_wasm|hashwx\.wasm|pako/.test(u)) dbg('▶ wasm ' + u.split('/').pop());
    } catch (e) { }
  };
  page.on('request', onReq);
  const onRes = async (r) => {
    try {
      const u = r.url();
      if (/cap\.rainyun\.cn/.test(u) && r.request().method() !== 'OPTIONS') {
        let b = ''; try { b = (await r.text()).slice(0, 400); } catch (e) { b = '<read-fail:' + e.message + '>'; }
        let hd = '';
        try { const h = r.headers(); hd = ' ct=' + (h['content-type'] || '?') + ' len=' + (h['content-length'] || '?'); } catch (e) { }
        dbg('◀ ' + r.status() + ' ' + u.replace('https://cap.rainyun.cn', '') + hd + ' :: ' + b);
      }
      if (/api\.v2\.rainyun\.com\/user\/reward\/tasks/.test(u) && r.request().method() !== 'OPTIONS') {
        let b = ''; try { b = (await r.text()).slice(0, 200); } catch (e) { }
        dbg('◀ ' + r.status() + ' reward/tasks :: ' + b);
      }
    } catch (e) { }
  };
  page.on('response', onRes);
  try {
    let onReward = false;
    for (let i = 0; i < 3 && !onReward; i++) {
      await page.goto(ORIGIN + '/account/reward/earn', { waitUntil: 'networkidle2', timeout: 120000 });
      await sleep(5000 + i * 2000);
      const pth = await page.evaluate(function () { return location.pathname + location.hash; });
      dbg('积分页路径：' + pth);
      if (/auth\/login/.test(pth)) {
        warn('打开积分页被踢回登录页，重新登录');
        const re = await browserLogin(BROWSE.acc || { user: '', pass: '' });
        if (!re) return { done: false, reason: '会话失效且重登失败' };
        continue;
      }
      onReward = /reward/.test(pth) || /每日签到/.test(await page.evaluate(function () { return document.body.innerText || ''; }));
    }
    if (!onReward) return { done: false, reason: '积分页打不开' };
    await page.evaluate(function () {
      document.querySelectorAll('.modal-backdrop').forEach(function (e) { e.remove(); });
      document.body.classList.remove('modal-open');
    });
    await sleep(600);

    const st = await page.evaluate(inPageCardState);
    dbg('签到卡片：' + JSON.stringify(st));
    if (!st.found) return { done: false, reason: '页面上找不到「每日签到」卡片', points: await page.evaluate(inPagePoints) };
    if (st.done) return { done: true, already: true, modal: st.text, points: await page.evaluate(inPagePoints) };
    if (!st.badge) return { done: false, reason: '卡片存在但无可点按钮：' + String(st.text || ''), points: await page.evaluate(inPagePoints) };

    dbg('点击「' + st.badge[2] + '」');
    await humanClick(page, st.badge[0], st.badge[1]);
    await sleep(3500);

    const opt = await page.evaluate(inPageRewardOption, REWARD);
    if (!opt) {
      const modal = await page.evaluate(inPageModalText);
      return { done: false, reason: '未出现奖励选择弹窗：' + modal.slice(0, 60), points: await page.evaluate(inPagePoints) };
    }
    info('选择奖励：' + (REWARD === 'ticket' ? '抽奖券 ×1' : '500 积分'));
    await humanClick(page, opt[0], opt[1]);
    await sleep(2500);

    // Cap.js 一般会自动弹出并完成；若需要交互就点一下 widget
    let clicked = false;
    for (let i = 0; i < 20; i++) {
      const box = await page.evaluate(inPageCapWidgetBox);
      if (box) {
        dbg('点击 cap-widget ' + JSON.stringify(box.map(Math.round)));
        await humanClick(page, box[0], box[1]);
        clicked = true;
        break;
      }
      await sleep(700);
    }
    if (clicked) info('已触发人机验证（Cap.js：hashwx 工作量证明 + 指纹采集）');
    else dbg('未出现 cap-widget（可能免交互直接提交）');

    let blocked = false;
    const onBlocked = (r) => {
      try {
        if (/cap\.rainyun\.cn/.test(r.url()) && r.status() === 403) blocked = true;
      } catch (e) { }
    };
    page.on('response', onBlocked);

    let last = '';
    let reclick = 0;
    for (let i = 0; i < 120; i++) {
      await sleep(2000);
      const modal = await page.evaluate(inPageModalText);
      if (modal && modal !== last) { dbg('弹窗：' + modal.slice(0, 90)); last = modal; }
      // 每 20 秒检查一次 cap-widget 是否还停在待点击态，是就补点
      if (i > 0 && i % 10 === 0 && reclick < 3) {
        const w = await page.evaluate(function () {
          const el = document.querySelector('cap-widget');
          if (!el) return null;
          const sr = el.shadowRoot;
          const txt = sr ? (sr.innerText || '').replace(/\s+/g, ' ') : '';
          const r = el.getBoundingClientRect();
          return { txt: txt.slice(0, 40), box: [r.left + r.width / 2, r.top + r.height / 2] };
        });
        if (w) {
          dbg('widget 状态：' + w.txt);
          if (!/完成验证|你是真人$|已验证/.test(w.txt)) {
            reclick++;
            dbg('补点 cap-widget 第 ' + reclick + ' 次');
            await page.mouse.click(w.box[0], w.box[1]);
          }
        }
      }
      if (blocked) {
        warn('人机验证服务返回 403 Blocked（该出口 IP 被临时限流），本次放弃');
        return { done: false, reason: 'cap.rainyun.cn 返回 403 Blocked（IP 限流，稍后重试）', points: await page.evaluate(inPagePoints) };
      }
      if (/今日已签到|已领取|明天再来/.test(modal)) {
        return { done: true, modal: modal, points: await page.evaluate(inPagePoints), submitBodies: submitBodies };
      }
      if (/失败|出错|错误|异常|请重试|过于频繁/.test(modal)) {
        return { done: false, reason: 'UI 提示：' + modal.slice(0, 60), points: await page.evaluate(inPagePoints) };
      }
      if (!modal && i > 3) {
        return { done: true, modal: '', points: await page.evaluate(inPagePoints), submitBodies: submitBodies };
      }
    }
    return { done: false, reason: '等待签到结果超时', points: await page.evaluate(inPagePoints) };
  } finally {
    try { page.off('request', onReq); } catch (e) { }
    try { page.off('response', onRes); } catch (e) { }
  }
}

// 用浏览器上下文直接查任务状态（同一会话，最可靠）
async function apiTasks() {
  return BROWSE.page.evaluate(async function (api) {
    const csrf = (document.cookie.split('; ').filter(function (c) { return c.indexOf('X-CSRF-Token=') === 0; })[0] || '').split('=')[1] || '';
    const r = await fetch(api + '/user/reward/tasks', {
      credentials: 'include',
      headers: { accept: 'application/json, text/plain, */*', 'RYS': String(0 + Date.now() / 1000), 'X-CSRF-Token': csrf },
    });
    try { return await r.json(); } catch (e) { return null; }
  }, API);
}
async function apiMe() {
  return BROWSE.page.evaluate(async function (api) {
    const r = await fetch(api + '/user/', { credentials: 'include' });
    try { return await r.json(); } catch (e) { return null; }
  }, API);
}

// ───────────────────────── 主流程 ─────────────────────────
async function runAccount(acc, idx) {
  const label = '账号' + idx + ' ' + mask(acc.user);
  log(C.b + '━━━ ' + label + ' ━━━' + C.x);

  if (!BROWSE.browser) {
    const ctx = await launch();
    if (!ctx) return { label, status: 'fail', reason: '可用内存不足，已跳过（保护青龙）' };
    BROWSE = ctx;
  }
  BROWSE.acc = acc;
  if (BROWSE.loggedAs !== acc.user) {
    const okLogin = await browserLogin(acc);
    if (!okLogin) return { label, status: 'fail', reason: '登录失败' };
    BROWSE.loggedAs = acc.user;
  }

  const meR = await apiMe();
  const me = meR && Number(meR.code) === 200 ? meR.data : null;
  if (!me) return { label, status: 'fail', reason: '取用户信息失败' };
  const before = Number(me.Points || 0);
  info('用户 ' + (me.Name || '') + ' · ID ' + (me.ID || '') + ' · 积分 ' + before);

  const tR = await apiTasks();
  const tasks = tR && Number(tR.code) === 200 ? (tR.data || []) : null;
  if (!tasks) return { label, status: 'fail', reason: '任务列表获取失败' };
  const task = tasks.filter((t) => (t.Name || t.TaskName || '') === TASK_NAME)[0]
    || tasks.filter((t) => String(t.Name || t.TaskName || '').indexOf('签到') >= 0)[0];
  if (!task) return { label, status: 'fail', reason: '未找到每日签到任务' };

  const force = String(env('rainyun_debug', '')) === 'force';
  if (Number(task.Status) === 2 && !force) {
    ok('今日已签到（Status=2），跳过');
    return { label, status: 'done', points: before };
  }

  info('进入签到流程（Cap.js 人机验证自动完成）');
  const res = await browserSignin();
  dbg('UI 结果：' + JSON.stringify({ done: res.done, already: !!res.already, points: res.points, reason: res.reason }));
  if (res.submitBodies && res.submitBodies.length) dbg('提交体：' + res.submitBodies[0].slice(0, 240));

  if (!res.done) return { label, status: 'fail', reason: res.reason || '签到未完成', before };

  // 回读确认
  const me2R = await apiMe();
  const after = me2R && Number(me2R.code) === 200 ? Number(me2R.data.Points || 0) : before;
  const t2R = await apiTasks();
  const t2 = t2R && Number(t2R.code) === 200 ? t2R.data || [] : [];
  const st2 = Number((t2.filter((t) => (t.Name || '') === TASK_NAME)[0] || {}).Status);
  const gained = after - before;

  if (res.already) {
    ok('今日已签到（页面确认）· 当前 ' + after + ' 分');
    return { label, status: 'done', points: after };
  }
  if (st2 === 2 || gained > 0) {
    ok('签到成功' + (gained > 0 ? ' +' + gained + ' 分' : '') + ' · 当前 ' + after);
    return { label, status: 'ok', before, points: after, gained };
  }
  return { label, status: 'ok', before, points: after, gained, reason: 'UI 已完成，积分未变化（可能选了抽奖券）' };
}

async function main() {
  log(C.b + '════════════════════════════════════════' + C.x);
  log(C.b + '   🌈  雨云 · 每日签到（Cap.js 版） v2.1' + C.x);
  log(C.b + '════════════════════════════════════════' + C.x);
  const accounts = parseAccounts();
  // 变量诊断：直接显示各 Secret 是否填了（不打印明文密码），便于排查账号2"未配置/登录失败"
  info('变量诊断: RAINYUN_USER=' + (env('RAINYUN_USER') ? '已填' : '空')
    + ' RAINYUN_PWD=' + (env('RAINYUN_PWD') ? '已填' : '空')
    + ' RAINYUN_USER_2=' + (env('RAINYUN_USER_2') ? '已填' : '空')
    + ' RAINYUN_PWD_2=' + (env('RAINYUN_PWD_2') ? '已填' : '空'));
  if (!accounts.length) { err('未配置账号：GitHub Actions 请设 RAINYUN_USER/RAINYUN_PWD Secrets；青龙请设 rainyun_account=账号#密码'); process.exit(1); }
  info('账号 ' + accounts.length + ' 个 · 推送 ' + (PUSH ? '开' : '关') + ' · 奖励 ' + (REWARD === 'ticket' ? '抽奖券' : '500积分'));

  const results = [];
  for (let i = 0; i < accounts.length; i++) {
    try { results.push(await runAccount(accounts[i], i + 1)); }
    catch (e) {
      err('账号异常：' + (e && e.message));
      if (env('rainyun_debug') === '1') console.log(e && e.stack);
      results.push({ label: '账号' + (i + 1), status: 'fail', reason: e && e.message });
    }
    if (i < accounts.length - 1) await sleep(5000 + Math.random() * 8000);
  }
  await closeBrowser();

  const okN = results.filter((r) => r.status === 'ok').length;
  const doneN = results.filter((r) => r.status === 'done').length;
  const failN = results.filter((r) => r.status === 'fail').length;
  log(C.b + '────────────────────────────────────────' + C.x);
  log('📊 成功 ' + okN + ' · 已签 ' + doneN + ' · 失败 ' + failN);
  for (const r of results) {
    const icon = r.status === 'ok' ? '✅' : (r.status === 'done' ? '💤' : '❌');
    log('   ' + icon + ' ' + r.label + (r.gained ? ' +' + r.gained + '分' : '') +
      (r.points !== undefined ? ' → ' + r.points : '') + (r.reason ? ' (' + r.reason + ')' : ''));
  }

  if (PUSH) {
    const title = '雨云签到 ' + (failN ? '部分失败' : '全部完成') + ' · ' + new Date().toLocaleDateString('zh-CN');
    const lines = results.map((r) => {
      const icon = r.status === 'ok' ? '✅' : (r.status === 'done' ? '💤' : '❌');
      return icon + ' ' + r.label + (r.gained ? ' +' + r.gained + '分' : '') +
        (r.points !== undefined ? '（余额 ' + r.points + '）' : '') + (r.reason ? ' — ' + r.reason : '');
    });
    const content = lines.join('\n') + '\n\n📊 成功 ' + okN + ' · 已签 ' + doneN + ' · 失败 ' + failN;
    try {
      const r = await doNotify(title, content);
      log('📮 推送结果：' + r);
    } catch (e) { warn('推送失败：' + (e && e.message)); }
  }
  process.exit(failN > 0 && okN === 0 && doneN === 0 ? 1 : 0);
}

main().catch(function (e) { err('脚本异常：' + ((e && e.stack) || e)); process.exit(1); });
