import axios from "axios";

// Use Vite env at build-time, fallback to localhost:9001
export const BASE_URL = import.meta.env.VITE_APP_BASE_URL;

const api = axios.create({ baseURL: BASE_URL });

export default api;