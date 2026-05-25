import axios from "axios"

const api = axios.create({
  baseURL: "/api",
  headers: { "Content-Type": "application/json" },
})

api.interceptors.response.use(
  (res) => res,
  (err) => {
    console.error("[API Error]", err.response?.data || err.message)
    return Promise.reject(err)
  }
)

export const getThreats = () => api.get("/threats")
export const getControls = () => api.get("/controls")
export const getThreatCats = () => api.get("/categories/threats")
export const getControlCats = () => api.get("/categories/controls")
export const getStats = () => api.get("/stats")

// Existing DB items
export const recommendControls = (body) =>
  api.post(`/recommend/controls?t=${Date.now()}`, body)

export const recommendThreats = (body) =>
  api.post(`/recommend/threats?t=${Date.now()}`, body)

// Unknown input, not present in DB
export const recommendControlsCustom = (body) =>
  api.post(`/ml/unknown-threat?t=${Date.now()}`, body)

export const recommendThreatsCustom = (body) =>
  api.post(`/ml/unknown-control?t=${Date.now()}`, body)

export const saveSelection = (body) =>
  api.post(`/selections?t=${Date.now()}`, body)

export const riskPair = (body) =>
  api.post(`/analysis/pair?t=${Date.now()}`, body)

export const riskOrg = (body) =>
  api.post(`/analysis/org?t=${Date.now()}`, body)

export default api