import { api } from "@/lib/api";
import { useAnalysisStore } from "@/store/analysis-store";
import { useQuery } from "@tanstack/react-query";
import { useEffect } from "react";

export function useAnalysis(id: string | undefined) {
  const { setCurrentAnalysis } = useAnalysisStore();

  const query = useQuery({
    queryKey: ["analysis", id],
    queryFn: () => api.getAnalysis(id!),
    enabled: !!id,
    refetchInterval: (query) => {
      const data = query.state.data?.data;
      if (data?.status === "pending" || data?.status === "processing") {
        return 2000;
      }
      return false;
    },
  });

  useEffect(() => {
    if (query.data?.data) {
      setCurrentAnalysis(query.data.data);
    }
  }, [query.data?.data, setCurrentAnalysis]);

  return {
    analysis: query.data?.data ?? null,
    isLoading: query.isLoading,
    error: query.error,
    refetch: query.refetch,
  };
}

export function useAnalysesList(
  page = 1,
  pageSize = 20,
  status?: string,
  riskLevel?: string,
  search?: string,
) {
  return useQuery({
    queryKey: ["analyses", page, pageSize, status, riskLevel, search],
    queryFn: () => api.listAnalyses(page, pageSize, status, riskLevel, search),
  });
}
