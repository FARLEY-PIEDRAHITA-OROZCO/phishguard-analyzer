"use client";

import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";
import { useAnalysisStore } from "@/store/analysis-store";
import { useMutation } from "@tanstack/react-query";
import { FileText, Loader2, Upload, Zap } from "lucide-react";
import { useRouter } from "next/navigation";
import { useCallback, useRef, useState } from "react";
import { toast } from "sonner";

export function UploadForm() {
  const router = useRouter();
  const { setIsAnalyzing } = useAnalysisStore();
  const [dragActive, setDragActive] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  const mutation = useMutation({
    mutationFn: (file: File) => api.uploadEmail(file),
    onSuccess: (data) => {
      setIsAnalyzing(false);
      if (data.data?.id) {
        toast.success("Analysis completed");
        router.push(`/analysis/${data.data.id}`);
      }
    },
    onError: (error) => {
      setIsAnalyzing(false);
      toast.error(error instanceof Error ? error.message : "Upload failed");
    },
  });

  const handleFile = useCallback(
    (file: File) => {
      if (
        !file.name.toLowerCase().endsWith(".eml") &&
        !file.name.toLowerCase().endsWith(".txt")
      ) {
        toast.error("Please upload a .eml or .txt file");
        return;
      }
      if (file.size > 10 * 1024 * 1024) {
        toast.error("File too large (max 10MB)");
        return;
      }
      setIsAnalyzing(true);
      mutation.mutate(file);
    },
    [mutation, setIsAnalyzing],
  );

  const handleDrop = useCallback(
    (e: React.DragEvent) => {
      e.preventDefault();
      setDragActive(false);
      const file = e.dataTransfer.files[0];
      if (file) handleFile(file);
    },
    [handleFile],
  );

  const handleChange = useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) => {
      const file = e.target.files?.[0];
      if (file) handleFile(file);
    },
    [handleFile],
  );

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Upload className="h-5 w-5 text-primary" />
          Upload Email File
        </CardTitle>
        <CardDescription>
          Upload a .eml file or .txt file containing the full email source
        </CardDescription>
      </CardHeader>
      <CardContent>
        <div
          className={cn(
            "relative flex flex-col items-center justify-center rounded-xl border-2 border-dashed p-12 transition-all duration-200",
            dragActive
              ? "border-primary bg-primary/5"
              : "border-border hover:border-primary/50 hover:bg-accent/50",
          )}
          onDragOver={(e) => {
            e.preventDefault();
            setDragActive(true);
          }}
          onDragLeave={() => setDragActive(false)}
          onDrop={handleDrop}
          onClick={() => inputRef.current?.click()}
        >
          <input
            ref={inputRef}
            type="file"
            accept=".eml,.txt"
            className="hidden"
            onChange={handleChange}
          />

          {mutation.isPending ? (
            <>
              <Loader2 className="mb-4 h-10 w-10 animate-spin text-primary" />
              <p className="text-sm font-medium">Analyzing email...</p>
              <p className="mt-1 text-xs text-muted-foreground">
                Parsing headers, URLs, and performing security checks
              </p>
            </>
          ) : (
            <>
              <div className="mb-4 rounded-full bg-primary/10 p-3">
                <FileText className="h-8 w-8 text-primary" />
              </div>
              <p className="text-sm font-medium">
                Drop your email file here, or click to browse
              </p>
              <p className="mt-1 text-xs text-muted-foreground">
                Supports .eml and .txt files up to 10MB
              </p>
              <Button variant="glass" size="sm" className="mt-4" type="button">
                <Upload className="mr-2 h-4 w-4" />
                Select File
              </Button>
            </>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
