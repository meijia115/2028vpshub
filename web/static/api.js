// 原生 ES Module API 请求封装：自动使用当前入口路径下的相对地址 ./api/...
let onUnauthorized = null;

export function setUnauthorizedHandler(fn) {
  onUnauthorized = fn;
}

export async function apiRequest(path, options = {}) {
  const clean = path.startsWith("/") ? path.slice(1) : path;
  const opts = {
    method: options.method || "GET",
    credentials: "same-origin",
    headers: { ...(options.headers || {}) },
  };
  if (options.body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(options.body);
  }
  let res;
  try {
    res = await fetch(`./${clean}`, opts);
  } catch (err) {
    throw new Error(`无法连接面板后端：${err.message || "网络异常"}`);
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
  let res;
  try {
    res = await fetch(`./${clean}`, {
      method: "POST",
      credentials: "same-origin",
      body: formData,
    });
  } catch (err) {
    throw new Error(`上传请求失败：${err.message || "网络异常"}`);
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
