import type { InferenceProviderResult, InferenceRequest } from "../types.js";
import { estimateTokens } from "../security/policyGuard.js";

export interface InferenceProvider {
  complete(request: InferenceRequest): Promise<InferenceProviderResult>;
}

/**
 * Deterministic zero-egress mock provider for local development, CI tests, and air-gapped demos.
 */
export class LocalMockInferenceProvider implements InferenceProvider {
  async complete(request: InferenceRequest): Promise<InferenceProviderResult> {
    const started = performance.now();
    const promptTokens = estimateTokens(request.prompt);
    const summarySnippet = request.prompt.trim().slice(0, 96);
    const output = `[local-mock:${request.model}] Governed response generated for prompt: "${summarySnippet}"`;
    const completionTokens = Math.min(request.maxOutputTokens, estimateTokens(output));

    return {
      model: request.model,
      output,
      promptTokens,
      completionTokens,
      provider: "local-mock",
      latencyMs: Number((performance.now() - started).toFixed(3))
    };
  }
}

/**
 * Proxies approved prompts to an internal on-premise LLM endpoint (e.g., Ollama / vLLM / llama.cpp).
 */
export class UpstreamHttpInferenceProvider implements InferenceProvider {
  private readonly upstreamUrl: string;
  private readonly timeoutMs: number;

  constructor(upstreamUrl: string, timeoutMs: number) {
    this.upstreamUrl = upstreamUrl;
    this.timeoutMs = timeoutMs;
  }

  async complete(request: InferenceRequest): Promise<InferenceProviderResult> {
    const started = performance.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const response = await fetch(this.upstreamUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          model: request.model,
          prompt: request.prompt,
          max_tokens: request.maxOutputTokens,
          temperature: request.temperature,
          stream: false
        }),
        signal: controller.signal
      });

      if (!response.ok) {
        throw new Error(`Upstream inference failed with status ${response.status}.`);
      }

      const data = (await response.json()) as {
        response?: string;
        output?: string;
        prompt_tokens?: number;
        completion_tokens?: number;
      };

      const output = data.output ?? data.response ?? "";
      return {
        model: request.model,
        output,
        promptTokens: data.prompt_tokens ?? estimateTokens(request.prompt),
        completionTokens: data.completion_tokens ?? estimateTokens(output),
        provider: "upstream-http",
        latencyMs: Number((performance.now() - started).toFixed(3))
      };
    } finally {
      clearTimeout(timer);
    }
  }
}
