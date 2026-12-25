import { useCallback, useEffect, useState } from "react";
import type { Json, LedgerItem } from "./ledger";

export interface Person { name: string; sub: string; operator: boolean }
export interface Money { value: number; currency: string }
export interface Action { name: string; per_request?: Money; total?: Money; approval_above?: Money }
export interface Agent {
  passport: string;
  agentId: string;
  expires: number;
  task: { name: string; model?: string; gateway?: string };
  principal: string;
  mine: boolean;
  visa: { hosts: string[]; actions: Action[] };
  status: "active" | "suspended" | "revoked";
  score: number;
  scores: number[];
  spent: Record<string, number>;
}
export interface Approval {
  id: string;
  task: string;
  status: "pending" | "approved" | "rejected" | "expired";
  created: string;
  expires: string;
  method: string;
  host: string;
  target: string;
  reason: string;
  body: string | null;
  fields: Record<string, Json> | null;
  justification: string | null;
  note: string | null;
}
export interface Audit { items: LedgerItem[]; checkpoint: string; keys: JsonWebKey[] }
export interface Operator {
  policies: Record<string, Json>[];
  gateways: { name: string; egress: string[]; ready: boolean }[];
}

export class ApiError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

export async function api<T>(path: string, body?: unknown): Promise<T> {
  const csrf = document.cookie.match(/(?:^|; )XSRF-TOKEN=([^;]*)/)?.[1];
  const response = await fetch(path, body === undefined ? {} : {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-XSRF-TOKEN": decodeURIComponent(csrf ?? "") },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw new ApiError(response.status, messageFor(response.status));
  const text = await response.text();
  return (text ? JSON.parse(text) : undefined) as T;
}

function messageFor(status: number): string {
  if (status === 401) return "Your session has ended. Reload the page to sign in again.";
  if (status === 409) return "This request was already decided or has expired.";
  if (status === 502) return "The platform did not answer. Nothing was changed.";
  return `The console answered with an error (${status}).`;
}

/** Loads now and every three seconds. Keeps the last data if a refresh fails. */
export function usePolling<T>(path: string) {
  const [data, setData] = useState<T>();
  const [error, setError] = useState<string>();
  const refresh = useCallback(async () => {
    try {
      setData(await api<T>(path));
      setError(undefined);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "The console cannot be reached.");
    }
  }, [path]);
  useEffect(() => {
    void refresh();
    const timer = setInterval(refresh, 3000);
    return () => clearInterval(timer);
  }, [refresh]);
  return { data, error, refresh };
}
