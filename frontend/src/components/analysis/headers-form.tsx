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
import { useAnalysisStore } from "@/store/analysis-store";
import { useMutation } from "@tanstack/react-query";
import { Code2, Loader2 } from "lucide-react";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { toast } from "sonner";

export function HeadersForm() {
  const router = useRouter();
  const { setIsAnalyzing } = useAnalysisStore();
  const [headers, setHeaders] = useState("");

  const mutation = useMutation({
    mutationFn: (headers: string) => api.analyzeHeaders(headers),
    onSuccess: (data) => {
      setIsAnalyzing(false);
      if (data.data?.id) {
        toast.success("Header analysis completed");
        router.push(`/analysis/${data.data.id}`);
      }
    },
    onError: (error) => {
      setIsAnalyzing(false);
      toast.error(error instanceof Error ? error.message : "Analysis failed");
    },
  });

  const handleSubmit = () => {
    if (!headers.trim()) {
      toast.error("Please paste email headers");
      return;
    }
    setIsAnalyzing(true);
    mutation.mutate(headers);
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Code2 className="h-5 w-5 text-primary" />
          Analyze Raw Headers
        </CardTitle>
        <CardDescription>
          Paste the raw email headers including From, To, SPF, DKIM, and DMARC
        </CardDescription>
      </CardHeader>
      <CardContent>
        <textarea
          className="min-h-[300px] w-full rounded-lg border border-input bg-background p-4 font-mono text-sm text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-ring"
          placeholder={`Paste raw email headers here...

Example:
Return-Path: <sender@example.com>
Received: from mail.example.com (192.168.1.1)
DKIM-Signature: v=1; a=rsa-sha256; d=example.com;
From: "John Doe" <john@example.com>
Authentication-Results: spf=pass; dkim=pass; dmarc=fail`}
          value={headers}
          onChange={(e) => setHeaders(e.target.value)}
        />
        <Button
          className="mt-4 w-full"
          onClick={handleSubmit}
          disabled={mutation.isPending}
        >
          {mutation.isPending ? (
            <>
              <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              Analyzing...
            </>
          ) : (
            "Analyze Headers"
          )}
        </Button>
      </CardContent>
    </Card>
  );
}
