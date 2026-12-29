// 原生 ES Module API 请求封装：自动使用当前入口路径下的相对地址 ./api/...
let onUnauthorized = null;

export function setUnauthorizedHandler(fn) {
  onUnauthorized = fn;
}

export async function apiRequest(path, options = {}) {
  const clean = path.startsWith("/") ? path.slice(1) : path;
  const timeoutMs = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : 35000;
  const controller = new AbortController();
  let timer = null;
  let onExtAbort = null;
  if (options.signal) {
    if (options.signal.aborted) {
      controller.abort(options.signal.reason);
    } else {
      onExtAbort = () => controller.abort(options.signal.reason);
      options.signal.addEventListener("abort", onExtAbort, { once: true });
    }
  }
  timer = window.setTimeout(() => controller.abort(new Error("请求超时")), timeoutMs);

  const opts = {
    method: options.method || "GET",
    credentials: "same-origin",
    signal: controller.signal,
    headers: {
      "X-VPSHub-Request": "1",
      ...(options.headers || {}),
    },
  };
  if (options.body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(options.body);
  }
  let res;
  try {
    res = await fetch(`./${clean}`, opts);
  } catch (err) {
    if (err && err.name === "AbortError") {
      throw new Error("请求已取消或等待响应超时");
    }
    throw new Error(`无法连接面板后端：${err.message || "网络异常"}`);
  } finally {
    if (timer) window.clearTimeout(timer);
    if (onExtAbort && options.signal) {
      options.signal.removeEventListener("abort", onExtAbort);
    }
  }
  let data = null;
  const ct = res.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    try {
      data = await res.json();
    } catch {
      data = null;
    }
  }
  if (!res.ok) {
    if (res.status === 401 && !options.skipAuthRedirect && typeof onUnauthorized === "function") {
      onUnauthorized();
    }
    const err = new Error((data && data.error) || `请求失败（HTTP ${res.status}）`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

export const apiGet = (path, opts) => apiRequest(path, { ...opts, method: "GET" });
export const apiPost = (path, body, opts) => apiRequest(path, { ...opts, method: "POST", body });
export const apiPut = (path, body, opts) => apiRequest(path, { ...opts, method: "PUT", body });
export const apiDelete = (path, opts) => apiRequest(path, { ...opts, method: "DELETE" });

export async function apiUpload(path, formData, options = {}) {
  const clean = path.startsWith("/") ? path.slice(1) : path;
  const timeoutMs = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : 180000;
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(new Error("上传超时")), timeoutMs);
  let res;
  try {
    res = await fetch(`./${clean}`, {
      method: "POST",
      credentials: "same-origin",
      signal: controller.signal,
      headers: {
        "X-VPSHub-Request": "1",
        ...(options.headers || {}),
      },
      body: formData,
    });
  } catch (err) {
    if (err && err.name === "AbortError") {
      throw new Error("上传已取消或超时");
    }
    throw new Error(`上传请求失败：${err.message || "网络异常"}`);
  } finally {
    window.clearTimeout(timer);
  }
  let data = null;
  const ct = res.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    try {
      data = await res.json();
    } catch {
      data = null;
    }
  }
  if (!res.ok) {
    if (res.status === 401 && !options.skipAuthRedirect && typeof onUnauthorized === "function") {
      onUnauthorized();
    }
    const err = new Error((data && data.error) || `上传失败（HTTP ${res.status}）`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}
