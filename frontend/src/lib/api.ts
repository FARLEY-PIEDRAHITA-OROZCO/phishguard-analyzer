import type {
  Analysis,
  AnalysisCreateResponse,
  AnalysisListItem,
  BlockedSender,
  BlockedSenderCreate,
  KnownSender,
  KnownSenderCreate,
  PaginatedResponse,
  SenderReputation,
  StandardResponse,
} from "@/types";
import axios, { type AxiosInstance } from "axios";

const API_BASE = process.env.NEXT_PUBLIC_API_URL ?? "/api/v1";

class ApiClient {
  private client: AxiosInstance;
  private token: string | null = null;

  constructor() {
    this.client = axios.create({
      baseURL: API_BASE,
      timeout: 120000,
      headers: {
        "Content-Type": "application/json",
      },
    });

    this.client.interceptors.request.use((config) => {
      if (this.token) {
        config.headers.Authorization = `Bearer ${this.token}`;
      }
      return config;
    });

    this.client.interceptors.response.use(
      (response) => response,
      (error) => {
        if (error.response) {
          const data = error.response.data;
          throw new Error(data.error ?? data.detail ?? "API request failed");
        }
        if (error.request) {
          throw new Error("Network error. Please check your connection.");
        }
        throw error;
      },
    );
  }

  setToken(token: string | null) {
    this.token = token;
  }

  async login(
    email: string,
    password: string,
  ): Promise<StandardResponse<{ access_token: string; token_type: string }>> {
    const { data } = await this.client.post("/auth/login", { email, password });
    return data;
  }

  async register(
    email: string,
    displayName: string,
    password: string,
  ): Promise<StandardResponse<UserResponse>> {
    const { data } = await this.client.post("/auth/register", {
      email,
      display_name: displayName,
      password,
    });
    return data;
  }

  async getMe(): Promise<StandardResponse<UserResponse>> {
    const { data } = await this.client.get("/auth/me");
    return data;
  }

  async uploadEmail(
    file: File,
  ): Promise<StandardResponse<AnalysisCreateResponse>> {
    const formData = new FormData();
    formData.append("file", file);
    const { data } = await this.client.post("/analyses/upload", formData, {
      headers: { "Content-Type": "multipart/form-data" },
      timeout: 300000,
    });
    return data;
  }

  async analyzeHeaders(
    headers: string,
  ): Promise<StandardResponse<AnalysisCreateResponse>> {
    const formData = new FormData();
    formData.append("raw_headers", headers);
    const { data } = await this.client.post("/analyses/headers", formData);
    return data;
  }

  async analyzeText(
    text: string,
  ): Promise<StandardResponse<AnalysisCreateResponse>> {
    const formData = new FormData();
    formData.append("text", text);
    const { data } = await this.client.post("/analyses/text", formData);
    return data;
  }

  async getAnalysis(id: string): Promise<StandardResponse<Analysis>> {
    const { data } = await this.client.get(`/analyses/${id}`);
    return data;
  }

  async listAnalyses(
    page = 1,
    pageSize = 20,
    status?: string,
    riskLevel?: string,
    search?: string,
  ): Promise<PaginatedResponse<AnalysisListItem>> {
    const params: Record<string, unknown> = { page, page_size: pageSize };
    if (status) params.status = status;
    if (riskLevel) params.risk_level = riskLevel;
    if (search) params.search = search;
    const { data } = await this.client.get("/analyses/", { params });
    return data;
  }

  async deleteAnalysis(id: string): Promise<StandardResponse<null>> {
    const { data } = await this.client.delete(`/analyses/${id}`);
    return data;
  }

  async downloadReport(id: string): Promise<Blob> {
    const { data } = await this.client.get(`/analyses/${id}/report`, {
      responseType: "blob",
    });
    return data;
  }

  async downloadReportPdf(id: string): Promise<Blob> {
    const { data } = await this.client.get(`/analyses/${id}/report/pdf`, {
      responseType: "blob",
    });
    return data;
  }

  async submitFindingFeedback(
    findingId: string,
    isPositive: boolean,
  ): Promise<StandardResponse<{ id: string; is_positive: boolean; created_at: string | null }>> {
    const { data } = await this.client.post(`/findings/${findingId}/feedback`, {
      is_positive: isPositive,
    });
    return data;
  }

  async validateDns(
    domain: string,
    dkimSelector?: string,
  ): Promise<
    StandardResponse<{
      domain: string;
      results: Record<string, unknown>;
      findings: Array<Record<string, unknown>>;
      risk_score: number;
    }>
  > {
    const { data } = await this.client.post("/analyses/dns/validate", {
      domain,
      dkim_selector: dkimSelector ?? "default",
    });
    return data;
  }

  async getProviderReliabilityStats(): Promise<
    StandardResponse<{
      providers: Array<{ source: string; total: number; positive: number; accuracy_pct: number }>;
    }>
  > {
    const { data } = await this.client.get("/findings/feedback/provider-stats");
    return data;
  }

  // --- Sender endpoints ---

  async getSenderReputation(
    email: string,
  ): Promise<StandardResponse<SenderReputation>> {
    const { data } = await this.client.get(
      `/senders/reputation/${encodeURIComponent(email)}`,
    );
    return data;
  }

  async listKnownSenders(): Promise<StandardResponse<KnownSender[]>> {
    const { data } = await this.client.get("/senders/known");
    return data;
  }

  async addKnownSender(
    sender: KnownSenderCreate,
  ): Promise<StandardResponse<KnownSender>> {
    const { data } = await this.client.post("/senders/known", sender);
    return data;
  }

  async confirmKnownSender(id: string): Promise<StandardResponse<KnownSender>> {
    const { data } = await this.client.post(`/senders/known/${id}/confirm`);
    return data;
  }

  async deleteKnownSender(id: string): Promise<StandardResponse<null>> {
    const { data } = await this.client.delete(`/senders/known/${id}`);
    return data;
  }

  async listBlockedSenders(): Promise<StandardResponse<BlockedSender[]>> {
    const { data } = await this.client.get("/senders/blocked");
    return data;
  }

  async addBlockedSender(
    sender: BlockedSenderCreate,
  ): Promise<StandardResponse<BlockedSender>> {
    const { data } = await this.client.post("/senders/blocked", sender);
    return data;
  }

  async deactivateBlockedSender(
    id: string,
  ): Promise<StandardResponse<BlockedSender>> {
    const { data } = await this.client.post(
      `/senders/blocked/${id}/deactivate`,
    );
    return data;
  }
}

export const api = new ApiClient();
