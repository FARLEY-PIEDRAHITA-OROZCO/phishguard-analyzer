import { create } from "zustand";
import type { Analysis, AnalysisListItem } from "@/types";

interface AnalysisState {
  currentAnalysis: Analysis | null;
  recentAnalyses: AnalysisListItem[];
  isAnalyzing: boolean;
  error: string | null;

  setCurrentAnalysis: (analysis: Analysis | null) => void;
  setRecentAnalyses: (analyses: AnalysisListItem[]) => void;
  addRecentAnalysis: (analysis: AnalysisListItem) => void;
  setIsAnalyzing: (value: boolean) => void;
  setError: (error: string | null) => void;
  reset: () => void;
}

export const useAnalysisStore = create<AnalysisState>((set) => ({
  currentAnalysis: null,
  recentAnalyses: [],
  isAnalyzing: false,
  error: null,

  setCurrentAnalysis: (analysis) => set({ currentAnalysis: analysis }),

  setRecentAnalyses: (analyses) => set({ recentAnalyses: analyses }),

  addRecentAnalysis: (analysis) =>
    set((state) => ({
      recentAnalyses: [analysis, ...state.recentAnalyses].slice(0, 50),
    })),

  setIsAnalyzing: (value) => set({ isAnalyzing: value }),

  setError: (error) => set({ error }),

  reset: () =>
    set({
      currentAnalysis: null,
      isAnalyzing: false,
      error: null,
    }),
}));
