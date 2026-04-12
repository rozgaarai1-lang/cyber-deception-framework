import axios from "axios";

const api = axios.create({
  baseURL: "/api",
  headers: { "Content-Type": "application/json" },
});

let _getToken: (() => string | null) | null = null;
let _refreshAuth: (() => Promise<string | null>) | null = null;

export function setAuthHelpers(
  getToken: () => string | null,
  refreshAuth: () => Promise<string | null>,
) {
  _getToken = getToken;
  _refreshAuth = refreshAuth;
}

api.interceptors.request.use((config) => {
  const token = _getToken?.();
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

let refreshPromise: Promise<string | null> | null = null;

api.interceptors.response.use(
  (response) => response,
  async (error) => {
    const original = error.config;
    if (
      error.response?.status === 401 &&
      !original._retry &&
      _refreshAuth
    ) {
      original._retry = true;
      if (!refreshPromise) {
        refreshPromise = _refreshAuth().finally(() => {
          refreshPromise = null;
        });
      }
      const newToken = await refreshPromise;
      if (newToken) {
        original.headers.Authorization = `Bearer ${newToken}`;
        return api(original);
      }
    }
    return Promise.reject(error);
  },
);

export default api;
