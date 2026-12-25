export type AIProviderId =
  | "groq"
  | "openrouter"
  | "gemini"
  | "openai"
  | "anthropic"
  | "nvidia";

export interface AIProviderModelInfo {
  model_id: string;
  display_name: string;
  context_window_tokens: number | null;
  max_output_tokens: number | null;
  max_output_tokens_note: string | null;
}

export interface AIProviderStatusResponse {
  provider_id: AIProviderId;
  display_name: string;
  api_key_env: string;
  base_url: string;
  api_key_configured: boolean;
  is_default_provider: boolean;
  default_model: string;
  selected_model: string;
  availability: "configured_untested" | "missing_api_key";
  models: AIProviderModelInfo[];
}

export interface AIProviderTestResponse {
  provider: AIProviderId;
  model: string;
  requested_model: string;
  returned_model: string;
  status: "ok" | "error";
  latency_ms: number | null;
  detail: string;
}

export interface DefaultAIProviderResponse {
  provider_id: AIProviderId;
  model: string;
}
