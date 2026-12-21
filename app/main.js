// ==============================================================================
// PiX 独立桌面客户端 (Native Desktop App)
// 标题: PiX
// 图标: 科技极客风格 "πx"
// 行为: 点击右上角 [X] 默认最小化至右下角系统托盘小图标，双击图标恢复，右键彻底退出
// ==============================================================================

const { app, BrowserWindow, Tray, Menu, nativeImage, ipcMain } = require("electron");
const path = require("path");
const http = require("http");
const { spawn, spawnSync } = require("child_process");

const PORT = 30141;
const MATRIX_PORT = 30142;
const TARGET_URL = `http://127.0.0.1:${PORT}`;
const MATRIX_URL = `http://127.0.0.1:${MATRIX_PORT}`;
const APP_DIR = __dirname;
const PROJECT_DIR = path.resolve(APP_DIR, "..");

let mainWindow = null;
let tray = null;
let isQuitting = false;
let backendProcess = null;
let matrixProcess = null;
let trayStatusTimer = null;
let connectPollTimer = null;

// 单实例锁 (防止重复打开多个窗口)
const gotTheLock = app.requestSingleInstanceLock();
if (!gotTheLock) {
  app.quit();
  process.exit(0);
}

app.on("second-instance", () => {
  if (mainWindow) {
    if (mainWindow.isMinimized()) mainWindow.restore();
    if (!mainWindow.isVisible()) mainWindow.show();
    mainWindow.focus();
  }
});

function checkPortOpen(port) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (ok) => {
      if (settled) return;
      settled = true;
      resolve(ok);
    };
    const req = http.get(`http://127.0.0.1:${port}/`, (res) => {
      res.resume();
      res.once("error", () => finish(false));
      const code = res.statusCode || 0;
      finish(code >= 200 && code < 500);
    });
    req.once("error", () => finish(false));
    req.setTimeout(400, () => {
      req.destroy();
      finish(false);
    });
  });
}

function stopOwnedProcess(child) {
  if (!child || child.killed || child.exitCode !== null) return;
  if (process.platform === "win32" && child.pid) {
    spawnSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], { windowsHide: true, stdio: "ignore" });
  } else {
    child.kill();
  }
}

function findPiWebJs() {
  const fs = require("fs");
  const local = path.join(PROJECT_DIR, "pi-web-source", "bin", "pi-web.js");
  const localNext = path.join(PROJECT_DIR, "pi-web-source", ".next");
  if (fs.existsSync(local) && fs.existsSync(localNext)) return local;
  const npmGlobal = path.join(
    process.env.APPDATA || "",
    "npm",
    "node_modules",
    "@agegr",
    "pi-web",
    "bin",
    "pi-web.js"
  );
  if (fs.existsSync(npmGlobal)) return npmGlobal;
  if (fs.existsSync(local)) return local;
  return null;
}

function resolveWorkDir() {
  if (process.env.PIX_WORKSPACE && require("fs").existsSync(process.env.PIX_WORKSPACE)) {
    return process.env.PIX_WORKSPACE;
  }
  return PROJECT_DIR;
}

function openServiceLogFd(workDir, name) {
  try {
    const fs = require("fs");
    const logDir = path.join(workDir, ".pix", "logs");
    fs.mkdirSync(logDir, { recursive: true });
    const logFile = path.join(logDir, `${name}.log`);
    if (fs.existsSync(logFile) && fs.statSync(logFile).size > 2 * 1024 * 1024) {
      fs.truncateSync(logFile, 0);
    }
    return fs.openSync(logFile, "a");
  } catch {
    return "ignore";
  }
}

function closeQuietly(fd) {
  if (typeof fd !== "number") return;
  try {
    require("fs").closeSync(fd);
  } catch {}
}

function startBackendServer() {
  if (backendProcess && backendProcess.exitCode === null) return;
  const piWebJs = findPiWebJs();
  const workDir = resolveWorkDir();
  const logFd = openServiceLogFd(workDir, "pi-web");
  const stdio = typeof logFd === "number" ? ["ignore", logFd, logFd] : "ignore";
  try {
    if (piWebJs) {
      backendProcess = spawn("node", [piWebJs, "--no-open"], {
        cwd: workDir,
        windowsHide: true,
        stdio
      });
    } else {
      backendProcess = spawn("cmd.exe", ["/c", "pi-web", "--no-open"], {
        cwd: workDir,
        windowsHide: true,
        stdio
      });
    }
    backendProcess.once("error", () => { backendProcess = null; });
    backendProcess.once("exit", () => { backendProcess = null; });
  } finally {
    closeQuietly(logFd);
  }
}

async function ensureMatrixServer() {
  if (await checkPortOpen(MATRIX_PORT)) return true;
  if (matrixProcess && matrixProcess.exitCode === null) return true;
  const matrixScript = path.join(PROJECT_DIR, "scripts", "matrix-server.mjs");
  if (!require("fs").existsSync(matrixScript)) return false;

  const workDir = resolveWorkDir();
  const logFd = openServiceLogFd(workDir, "matrix");
  const stdio = typeof logFd === "number" ? ["ignore", logFd, logFd] : "ignore";
  try {
    matrixProcess = spawn("node", [matrixScript], {
      cwd: workDir,
      env: { ...process.env, PIX_MATRIX_HOST: "127.0.0.1", PIX_MATRIX_PORT: String(MATRIX_PORT) },
      windowsHide: true,
      stdio
    });
    matrixProcess.once("error", () => { matrixProcess = null; });
    matrixProcess.once("exit", () => { matrixProcess = null; });
  } finally {
    closeQuietly(logFd);
  }
  return true;
}

function clearTimers() {
  if (trayStatusTimer) {
    clearInterval(trayStatusTimer);
    trayStatusTimer = null;
  }
  if (connectPollTimer) {
    clearInterval(connectPollTimer);
    connectPollTimer = null;
  }
}

function cleanupAndQuit() {
  isQuitting = true;
  clearTimers();
  stopOwnedProcess(matrixProcess);
  stopOwnedProcess(backendProcess);
  app.quit();
}

function createTray(iconPath) {
  if (tray) return;

  const trayImage = nativeImage.createFromPath(iconPath);
  tray = new Tray(trayImage);
  tray.setToolTip("PiX");

  const updateMenu = (isRunning, matrixRunning = false) => {
    const contextMenu = Menu.buildFromTemplate([
      {
        label: "显示 PiX 主界面",
        click: () => {
          if (mainWindow) {
            mainWindow.show();
            mainWindow.focus();
          }
        }
      },
      {
        label: "📊 攻击面实时进度看板 (:30142)",
        enabled: matrixRunning,
        click: () => require("electron").shell.openExternal(MATRIX_URL)
      },
      { type: "separator" },
      {
        label: isRunning ? "服务状态: 🟢 运行中 (30141 / 30142)" : "服务状态: ⚪ 未就绪",
        enabled: false
      },
      { type: "separator" },
      {
        label: "彻底退出 PiX",
        click: () => {
          cleanupAndQuit();
        }
      }
    ]);
    tray.setContextMenu(contextMenu);
  };

  let trayPolling = false;
  const refreshTrayStatus = async () => {
    if (trayPolling || isQuitting) return;
    trayPolling = true;
    try {
      const [webRunning, matrixRunning] = await Promise.all([
        checkPortOpen(PORT),
        checkPortOpen(MATRIX_PORT)
      ]);
      if (tray && !tray.isDestroyed()) updateMenu(webRunning, matrixRunning);
    } finally {
      trayPolling = false;
    }
  };
  refreshTrayStatus();
  if (trayStatusTimer) clearInterval(trayStatusTimer);
  trayStatusTimer = setInterval(refreshTrayStatus, 3000);
  trayStatusTimer.unref?.();

  // 双击托盘图标切换窗口显示/隐藏
  tray.on("double-click", () => {
    if (!mainWindow || mainWindow.isDestroyed()) return;
    if (mainWindow.isVisible()) {
      mainWindow.hide();
    } else {
      mainWindow.show();
      mainWindow.focus();
    }
  });

  // 单击托盘图标同样唤醒窗口
  tray.on("click", () => {
    if (!mainWindow || mainWindow.isDestroyed()) return;
    if (!mainWindow.isVisible()) {
      mainWindow.show();
      mainWindow.focus();
    }
  });
}

function createWindow() {
  const iconIco = path.join(APP_DIR, "icon.ico");
  const iconPng = path.join(APP_DIR, "icon.png");

  mainWindow = new BrowserWindow({
    title: "PiX",
    width: 1380,
    height: 880,
    minWidth: 900,
    minHeight: 600,
    backgroundColor: "#090d16",
    autoHideMenuBar: true,
    icon: iconIco,
    show: false,
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true
    }
  });

  // 标题栏固定显示 "PiX"
  mainWindow.setTitle("PiX");
  mainWindow.on("page-title-updated", (event) => {
    event.preventDefault();
    mainWindow.setTitle("PiX");
  });

  // 先加载极简 Loading 页面
  mainWindow.loadFile(path.join(APP_DIR, "loading.html"));
  mainWindow.once("ready-to-show", () => {
    mainWindow.show();
  });

  // 关键特性：拦截右上角 [X] 关闭按钮，默认缩小到右下角系统托盘
  mainWindow.on("close", (event) => {
    if (!isQuitting) {
      event.preventDefault();
      mainWindow.hide();
      return false;
    }
  });

  // 初始化系统托盘图标 (Windows 托盘优先使用多尺寸 .ico 渲染)
  createTray(iconIco);

  // 检查并连接后端 Web 接口
  async function connectToService() {
    const running = await checkPortOpen(PORT);
    if (!running) {
      startBackendServer();
    }
    await ensureMatrixServer();

    // 轮询等待端口就绪 (每 300ms 一次，最多等待 12s)
    if (connectPollTimer) clearInterval(connectPollTimer);
    let retries = 0;
    let polling = false;
    connectPollTimer = setInterval(async () => {
      if (polling || isQuitting) return;
      polling = true;
      try {
        retries++;
        const isUp = await checkPortOpen(PORT);
        if (isUp) {
          clearInterval(connectPollTimer);
          connectPollTimer = null;
          if (mainWindow && !mainWindow.isDestroyed()) {
            mainWindow.loadURL(TARGET_URL);
          }
        } else if (retries > 40) {
          clearInterval(connectPollTimer);
          connectPollTimer = null;
          if (mainWindow && !mainWindow.isDestroyed()) {
            mainWindow.webContents.executeJavaScript(`
              const el = document.getElementById("status-text");
              if (el) el.innerText = "服务启动超时，请检查端口 30141 是否被占用";
            `).catch(() => {});
          }
        }
      } finally {
        polling = false;
      }
    }, 300);
  }

  connectToService();
}

app.whenReady().then(() => {
  createWindow();

  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on("before-quit", () => {
  isQuitting = true;
  clearTimers();
});

app.on("window-all-closed", () => {
  // macOS 规范，Windows 下继续由托盘常驻守护
  if (process.platform === "darwin") {
    app.quit();
  }
});
