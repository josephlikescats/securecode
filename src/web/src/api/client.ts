import axios from 'axios'

const localBackendHost = 'http://127.0.0.1:8000'
const configuredBackend = window.localStorage.getItem('securecode.apiUrl')?.replace(/\/$/, '')
const deployedBackend = import.meta.env.VITE_API_URL?.replace(/\/$/, '')
const isSameOriginBackend = window.location.port === '8000' || window.location.host.startsWith('127.0.0.1:8000')
const baseURL = configuredBackend || deployedBackend || (isSameOriginBackend ? '' : localBackendHost)

axios.defaults.baseURL = baseURL
axios.defaults.headers.common['Content-Type'] = 'application/json'

export function setApiBaseUrl(url: string) {
  const normalized = url.replace(/\/$/, '')
  window.localStorage.setItem('securecode.apiUrl', normalized)
  axios.defaults.baseURL = normalized
}

export default axios
