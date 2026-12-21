import axios from "axios";
import type { AxiosInstance, AxiosRequestConfig, AxiosResponse } from "axios";

// Since axios 1.20 the request helpers resolve to a conditional type
// (`AxiosResponseResult<T, R, …>`) instead of `R` itself. TypeScript can't
// simplify that conditional when `R` is a generic parameter, which breaks the
// `<TData = …>(…): Promise<TData>` endpoint wrappers in src/http/endpoints.
// Re-expose the previous signatures — the promise resolves to `R` — for the
// helpers we use. Runtime behaviour is unchanged.
type RequestWithoutBody = <T = any, R = AxiosResponse<T>, D = any>(
  url: string,
  config?: AxiosRequestConfig<D>
) => Promise<R>;
type RequestWithBody = <T = any, R = AxiosResponse<T>, D = any>(
  url: string,
  data?: D,
  config?: AxiosRequestConfig<D>
) => Promise<R>;

export type ApiInstance = Omit<AxiosInstance, "get" | "delete" | "head" | "options" | "post" | "put" | "patch"> & {
  get: RequestWithoutBody;
  delete: RequestWithoutBody;
  head: RequestWithoutBody;
  options: RequestWithoutBody;
  post: RequestWithBody;
  put: RequestWithBody;
  patch: RequestWithBody;
};

const apiInstance = axios.create({
  headers: {
    "Content-Type": "application/json",
  },
  withCredentials: true,
  timeout: 120000, // 2 minutes timeout for API calls
}) as ApiInstance;

export default apiInstance;
