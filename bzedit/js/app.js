const PRESETS = [
  { id: "720p", label: "720p", w: 1280, h: 720 },
  { id: "1080p", label: "1080p", w: 1920, h: 1080 },
  { id: "2k", label: "2K", w: 2560, h: 1440 },
  { id: "4k", label: "4K", w: 3840, h: 2160 },
  { id: "ultrawide", label: "1920×720", w: 1920, h: 720 },
  { id: "square", label: "1:1 1080", w: 1080, h: 1080 },
];

const FORMATS = {
  jpeg: { mime: "image/jpeg", ext: "jpg", lossy: true },
  png: { mime: "image/png", ext: "png", lossy: false },
  webp: { mime: "image/webp", ext: "webp", lossy: true },
};

const canvas = document.getElementById("canvas");
const ctx = canvas.getContext("2d");
const fileInput = document.getElementById("fileInput");
const downloadBtn = document.getElementById("downloadBtn");
const dropzone = document.getElementById("dropzone");
const emptyState = document.getElementById("emptyState");
const presetsEl = document.getElementById("presets");
const customForm = document.getElementById("customForm");
const customW = document.getElementById("customW");
const customH = document.getElementById("customH");
const srcInfo = document.getElementById("srcInfo");
const cropInfo = document.getElementById("cropInfo");
const outInfo = document.getElementById("outInfo");
const formatSeg = document.getElementById("formatSeg");
const qualityBox = document.getElementById("qualityBox");
const qualityRange = document.getElementById("qualityRange");
const qualityVal = document.getElementById("qualityVal");
const qualityTip = document.getElementById("qualityTip");
const sizeBox = document.querySelector(".size-box");
const sizeInfo = document.getElementById("sizeInfo");
const sizeBar = document.getElementById("sizeBar");
const sizeHint = document.getElementById("sizeHint");

const state = {
  image: null,
  srcBytes: 0,
  target: { w: 1920, h: 1080, id: "1080p" },
  crop: { x: 0, y: 0, w: 0, h: 0 },
  view: { scale: 1, ox: 0, oy: 0 },
  drag: null,
  format: "jpeg",
  quality: 0.92,
};

/* ---------------- 实时体积估算 ---------------- */

const outCanvas = document.createElement("canvas");
const outCtx = outCanvas.getContext("2d");
const proxyCanvas = document.createElement("canvas");
const proxyCtx = proxyCanvas.getContext("2d");

let sizeToken = 0;
let sizeTimer = 0;
let sizeKey = "";
let webpSupported = true;

function encodeBlob() {
  const fmt = FORMATS[state.format];
  outCanvas.width = state.target.w;
  outCanvas.height = state.target.h;
  outCtx.imageSmoothingEnabled = true;
  outCtx.imageSmoothingQuality = "high";
  outCtx.clearRect(0, 0, outCanvas.width, outCanvas.height);
  outCtx.drawImage(
    state.image,
    state.crop.x,
    state.crop.y,
    state.crop.w,
    state.crop.h,
    0,
    0,
    outCanvas.width,
    outCanvas.height
  );
  const args = fmt.lossy ? [fmt.mime, state.quality] : [fmt.mime];
  return new Promise((resolve) => {
    let settled = false;
    let timer = 0;
    const done = (blob) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(blob || null);
    };
    // 大图 / WebP 编码可能非常慢，给一个兜底，避免界面永远停在“计算中”
    timer = setTimeout(() => done(null), 8000);
    try {
      outCanvas.toBlob(done, ...args);
    } catch (err) {
      done(null);
    }
  });
}

function currentKey() {
  return [
    Math.round(state.crop.x),
    Math.round(state.crop.y),
    Math.round(state.crop.w),
    Math.round(state.crop.h),
    state.target.w,
    state.target.h,
    state.format,
    state.quality,
  ].join("|");
}

function fmtBytes(n) {
  if (n === null || n === undefined) return "—";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1048576).toFixed(2)} MB`;
}

function setSizeBusy(busy) {
  sizeBox.classList.toggle("busy", busy);
  if (busy) sizeInfo.textContent = "计算中…";
}

function markSizeStale() {
  sizeBox.classList.add("stale");
}

function renderSize(size, approx) {
  sizeBox.classList.remove("stale");
  if (!size) {
    sizeInfo.textContent = "—";
    sizeBox.dataset.level = "";
    sizeBar.style.width = "0%";
    if (!webpSupported && state.format === "webp") {
      sizeHint.textContent = "当前浏览器不支持 WebP 编码，请改用 JPEG / PNG";
    } else {
      sizeHint.textContent = "编码失败或超时，请换小一点的输出尺寸";
    }
    return;
  }
  sizeInfo.textContent = `${approx ? "≈ " : ""}${fmtBytes(size)}`;
  if (state.srcBytes > 0) {
    const pct = (size / state.srcBytes) * 100;
    const shown = pct < 1 ? "<1" : pct.toFixed(pct < 10 ? 1 : 0);
    const tail = approx ? "（缩略图估算）" : "";
    sizeHint.textContent = `原图 ${fmtBytes(state.srcBytes)} · 约为原图的 ${shown}%${tail}`;
    sizeBar.style.width = `${Math.min(100, Math.max(1, pct)).toFixed(1)}%`;
    sizeBox.dataset.level = pct > 100 ? "danger" : pct > 60 ? "warn" : "";
  } else {
    const bpp = (size * 8) / (state.target.w * state.target.h);
    sizeHint.textContent = `约 ${bpp.toFixed(2)} bit / 像素${approx ? "（估算）" : ""}`;
    sizeBar.style.width = "100%";
    sizeBox.dataset.level = "";
  }
}

function proxySize() {
  const fmt = FORMATS[state.format];
  const max = 1024;
  const s = Math.min(1, max / Math.max(state.target.w, state.target.h));
  const w = Math.max(1, Math.round(state.target.w * s));
  const h = Math.max(1, Math.round(state.target.h * s));
  proxyCanvas.width = w;
  proxyCanvas.height = h;
  proxyCtx.imageSmoothingEnabled = true;
  proxyCtx.imageSmoothingQuality = "high";
  proxyCtx.drawImage(
    state.image,
    state.crop.x,
    state.crop.y,
    state.crop.w,
    state.crop.h,
    0,
    0,
    w,
    h
  );
  const args = fmt.lossy ? [fmt.mime, state.quality] : [fmt.mime];
  return new Promise((resolve) => {
    proxyCanvas.toBlob((blob) => {
      if (!blob) return resolve(0);
      const ratio = (state.target.w * state.target.h) / (w * h);
      resolve(Math.round(blob.size * ratio));
    }, ...args);
  });
}

async function measureSize() {
  if (!state.image) {
    setSizeBusy(false);
    sizeInfo.textContent = "—";
    sizeHint.textContent = "上传图片后实时估算";
    sizeBar.style.width = "0%";
    return;
  }
  const key = currentKey();
  if (key === sizeKey) {
    sizeBox.classList.remove("stale");
    return;
  }
  const fmt = FORMATS[state.format];
  const token = ++sizeToken;
  let est = 0;
  setSizeBusy(true);

  // WebP 全尺寸编码在大图上可能要数秒：先用缩略图给一个近似值，再精算覆盖
  if (fmt.mime === "image/webp") {
    est = await proxySize();
    if (token !== sizeToken) return;
    if (est) {
      setSizeBusy(false);
      renderSize(est, true);
    }
  }

  const blob = await encodeBlob();
  if (token !== sizeToken) return; // 已有更新的估算请求，交给它收尾
  setSizeBusy(false);
  if (blob) {
    sizeKey = key;
    renderSize(blob.size, false);
  } else if (est) {
    renderSize(est, true); // 精算超时，保留近似值
  } else {
    renderSize(0, false);
  }
}

function scheduleSize(delay) {
  clearTimeout(sizeTimer);
  sizeTimer = setTimeout(measureSize, delay === undefined ? 160 : delay);
}

/* ---------------- 格式 / 质量控件 ---------------- */

function syncFormatUI() {
  const fmt = FORMATS[state.format];
  formatSeg.querySelectorAll("button").forEach((b) => {
    b.classList.toggle("active", b.dataset.format === state.format);
  });
  const lossless = !fmt.lossy;
  qualityRange.disabled = lossless;
  qualityBox.classList.toggle("disabled", lossless);
  qualityVal.textContent = lossless ? "无损" : `${Math.round(state.quality * 100)}%`;
  qualityTip.textContent = lossless
    ? "PNG 无损编码，体积通常偏大"
    : "数值越低体积越小，画质越差";
  qualityRange.style.setProperty("--fill", `${((state.quality - 0.1) / 0.9) * 100}%`);
}

function setFormat(name) {
  if (!FORMATS[name] || (name === "webp" && !webpSupported)) return;
  state.format = name;
  syncFormatUI();
  markSizeStale();
  scheduleSize(0);
}

formatSeg.addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-format]");
  if (!btn || btn.disabled) return;
  setFormat(btn.dataset.format);
});

qualityRange.addEventListener("input", () => {
  state.quality = Number(qualityRange.value) / 100;
  qualityVal.textContent = `${qualityRange.value}%`;
  qualityRange.style.setProperty("--fill", `${((state.quality - 0.1) / 0.9) * 100}%`);
  markSizeStale();
  scheduleSize(240);
});

qualityRange.addEventListener("change", () => scheduleSize(0));

(function probeWebp() {
  const c = document.createElement("canvas");
  c.width = 1;
  c.height = 1;
  try {
    c.toBlob((blob) => {
      webpSupported = !!blob && blob.type === "image/webp";
      if (!webpSupported) {
        const btn = formatSeg.querySelector('[data-format="webp"]');
        btn.disabled = true;
        btn.title = "当前浏览器不支持 WebP 编码";
      }
    }, "image/webp", 0.9);
  } catch (err) {
    webpSupported = false;
  }
})();

/* ---------------- 画布与裁剪 ---------------- */

function handleSize() {
  const r = dropzone.getBoundingClientRect();
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  canvas.width = Math.max(1, Math.floor(r.width * dpr));
  canvas.height = Math.max(1, Math.floor(r.height * dpr));
  canvas.style.width = `${r.width}px`;
  canvas.style.height = `${r.height}px`;
  layoutImage();
  draw();
}

function layoutImage() {
  if (!state.image) return;
  const pad = 24;
  const availW = canvas.width - pad * 2;
  const availH = canvas.height - pad * 2;
  const scale = Math.min(availW / state.image.width, availH / state.image.height);
  state.view.scale = scale;
  state.view.ox = (canvas.width - state.image.width * scale) / 2;
  state.view.oy = (canvas.height - state.image.height * scale) / 2;
  if (!state.crop.w) fitCrop();
  clampCrop();
}

function aspect() {
  return state.target.w / state.target.h;
}

function fitCrop() {
  if (!state.image) return;
  const a = aspect();
  let w = state.image.width;
  let h = w / a;
  if (h > state.image.height) {
    h = state.image.height;
    w = h * a;
  }
  state.crop = {
    x: (state.image.width - w) / 2,
    y: (state.image.height - h) / 2,
    w,
    h,
  };
}

function clampCrop() {
  if (!state.image) return;
  const img = state.image;
  const a = aspect();
  state.crop.w = Math.min(Math.max(32, state.crop.w), img.width);
  state.crop.h = state.crop.w / a;
  if (state.crop.h > img.height) {
    state.crop.h = img.height;
    state.crop.w = state.crop.h * a;
  }
  state.crop.x = Math.min(Math.max(0, state.crop.x), img.width - state.crop.w);
  state.crop.y = Math.min(Math.max(0, state.crop.y), img.height - state.crop.h);
}

function imgToCanvas(p) {
  return {
    x: state.view.ox + p.x * state.view.scale,
    y: state.view.oy + p.y * state.view.scale,
  };
}

function eventPoint(e) {
  const r = canvas.getBoundingClientRect();
  const sx = canvas.width / r.width;
  const sy = canvas.height / r.height;
  return {
    x: (e.clientX - r.left) * sx,
    y: (e.clientY - r.top) * sy,
  };
}

function cropRectCanvas() {
  const p = imgToCanvas({ x: state.crop.x, y: state.crop.y });
  return {
    x: p.x,
    y: p.y,
    w: state.crop.w * state.view.scale,
    h: state.crop.h * state.view.scale,
  };
}

function handles(rect) {
  const s = 18;
  return {
    nw: { x: rect.x, y: rect.y, w: s, h: s },
    ne: { x: rect.x + rect.w - s, y: rect.y, w: s, h: s },
    sw: { x: rect.x, y: rect.y + rect.h - s, w: s, h: s },
    se: { x: rect.x + rect.w - s, y: rect.y + rect.h - s, w: s, h: s },
  };
}

function hit(rect, p) {
  return p.x >= rect.x && p.x <= rect.x + rect.w && p.y >= rect.y && p.y <= rect.y + rect.h;
}

function draw() {
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  if (!state.image) return;
  const { ox, oy, scale } = state.view;
  ctx.drawImage(state.image, ox, oy, state.image.width * scale, state.image.height * scale);

  const r = cropRectCanvas();
  ctx.save();
  ctx.fillStyle = "rgba(6, 8, 14, 0.55)";
  ctx.beginPath();
  ctx.rect(0, 0, canvas.width, canvas.height);
  ctx.rect(r.x, r.y, r.w, r.h);
  ctx.fill("evenodd");
  ctx.strokeStyle = "#6ee7c5";
  ctx.lineWidth = 3;
  ctx.strokeRect(r.x, r.y, r.w, r.h);

  ctx.strokeStyle = "rgba(255,255,255,0.35)";
  ctx.lineWidth = 1;
  for (let i = 1; i < 3; i++) {
    ctx.beginPath();
    ctx.moveTo(r.x + (r.w * i) / 3, r.y);
    ctx.lineTo(r.x + (r.w * i) / 3, r.y + r.h);
    ctx.moveTo(r.x, r.y + (r.h * i) / 3);
    ctx.lineTo(r.x + r.w, r.y + (r.h * i) / 3);
    ctx.stroke();
  }

  const hs = handles(r);
  ctx.fillStyle = "#e8edf7";
  Object.values(hs).forEach((h) => ctx.fillRect(h.x, h.y, h.w, h.h));
  ctx.restore();

  cropInfo.textContent = `${Math.round(state.crop.w)} × ${Math.round(state.crop.h)}`;
}

function setTarget(w, h, id) {
  state.target = { w, h, id };
  outInfo.textContent = `${w} × ${h}`;
  document.querySelectorAll(".presets button").forEach((b) => {
    b.classList.toggle("active", b.dataset.id === id);
  });
  fitCrop();
  draw();
  markSizeStale();
  scheduleSize(60);
}

function loadFile(file) {
  if (!file || !file.type.startsWith("image/")) return;
  const url = URL.createObjectURL(file);
  const img = new Image();
  img.onload = () => {
    URL.revokeObjectURL(url);
    state.image = img;
    state.srcBytes = file.size || 0;
    state.crop = { x: 0, y: 0, w: 0, h: 0 };
    emptyState.hidden = true;
    downloadBtn.disabled = false;
    srcInfo.textContent = `${img.width} × ${img.height} · ${fmtBytes(state.srcBytes)}`;
    layoutImage();
    draw();
    sizeKey = "";
    markSizeStale();
    scheduleSize(0);
  };
  img.src = url;
}

function onPointerDown(e) {
  if (!state.image) return;
  canvas.setPointerCapture(e.pointerId);
  const p = eventPoint(e);
  const r = cropRectCanvas();
  const hs = handles(r);
  for (const [name, box] of Object.entries(hs)) {
    if (hit(box, p)) {
      state.drag = { type: name, start: p, crop: { ...state.crop } };
      return;
    }
  }
  if (hit(r, p)) {
    state.drag = { type: "move", start: p, crop: { ...state.crop } };
  }
}

function onPointerMove(e) {
  if (!state.drag || !state.image) return;
  const p = eventPoint(e);
  const dx = (p.x - state.drag.start.x) / state.view.scale;
  const dy = (p.y - state.drag.start.y) / state.view.scale;
  const start = state.drag.crop;
  const a = aspect();
  if (state.drag.type === "move") {
    state.crop.x = start.x + dx;
    state.crop.y = start.y + dy;
  } else {
    let w = start.w;
    let x = start.x;
    let y = start.y;
    if (state.drag.type.includes("e")) w = start.w + dx;
    if (state.drag.type.includes("w")) {
      w = start.w - dx;
      x = start.x + dx;
    }
    w = Math.max(32, w);
    const h = w / a;
    if (state.drag.type.includes("n")) y = start.y + start.h - h;
    if (state.drag.type.includes("w")) x = start.x + start.w - w;
    state.crop = { x, y, w, h };
  }
  clampCrop();
  draw();
  markSizeStale();
}

function onPointerUp() {
  if (!state.drag) return;
  state.drag = null;
  scheduleSize(120);
}

function download() {
  if (!state.image) return;
  const fmt = FORMATS[state.format];
  encodeBlob().then((blob) => {
    if (!blob) {
      sizeHint.textContent = "导出失败：当前浏览器无法编码所选格式，请换 JPEG / PNG";
      return;
    }
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `wallpaper-${state.target.w}x${state.target.h}.${fmt.ext}`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });
}

PRESETS.forEach((p) => {
  const b = document.createElement("button");
  b.type = "button";
  b.dataset.id = p.id;
  b.textContent = p.label;
  b.addEventListener("click", () => setTarget(p.w, p.h, p.id));
  presetsEl.appendChild(b);
});

fileInput.addEventListener("change", (e) => loadFile(e.target.files[0]));
downloadBtn.addEventListener("click", download);
customForm.addEventListener("submit", (e) => {
  e.preventDefault();
  const w = Number(customW.value);
  const h = Number(customH.value);
  if (!w || !h) return;
  setTarget(Math.round(w), Math.round(h), "custom");
});

["dragenter", "dragover"].forEach((ev) => {
  dropzone.addEventListener(ev, (e) => {
    e.preventDefault();
  });
});
dropzone.addEventListener("drop", (e) => {
  e.preventDefault();
  loadFile(e.dataTransfer.files[0]);
});

canvas.addEventListener("pointerdown", onPointerDown);
canvas.addEventListener("pointermove", onPointerMove);
canvas.addEventListener("pointerup", onPointerUp);
canvas.addEventListener("pointercancel", onPointerUp);
window.addEventListener("resize", handleSize);

syncFormatUI();
setTarget(1920, 1080, "1080p");
handleSize();
