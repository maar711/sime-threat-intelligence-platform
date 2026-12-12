import { useCallback, useEffect, useState } from 'react';

import { apiFetch } from './api';

interface ApiState<T> {
  data: T | null;
  loading: boolean;
  error: string | null;
}

export function useApi<T>(path: string | null, refreshMs = 0) {
  const [state, setState] = useState<ApiState<T>>({
    data: null,
    loading: Boolean(path),
    error: null,
  });

  const load = useCallback(async () => {
    if (!path) return;
    setState((previous) => ({ ...previous, loading: previous.data === null, error: null }));
    try {
      const data = await apiFetch<T>(path);
      setState({ data, loading: false, error: null });
    } catch (error) {
      setState((previous) => ({
        data: previous.data,
        loading: false,
        error: error instanceof Error ? error.message : 'تعذّر تحميل البيانات',
      }));
    }
  }, [path]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!refreshMs || !path) return;
    const timer = window.setInterval(() => {
      void load();
    }, refreshMs);
    return () => window.clearInterval(timer);
  }, [load, path, refreshMs]);

  return { ...state, reload: load };
}
