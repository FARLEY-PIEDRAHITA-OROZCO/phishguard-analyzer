"use client";

import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { api } from "@/lib/api";
import { useQuery } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";

export function ProviderReliability() {
  const { data, isLoading } = useQuery({
    queryKey: ["provider-reliability"],
    queryFn: () => api.getProviderReliabilityStats(),
  });

  const providers = data?.success ? (data.data?.providers ?? []) : [];

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-sm font-medium">
          <ShieldCheck className="h-4 w-4" />
          Provider Reliability
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        {isLoading && (
          <div className="space-y-2">
            {[1, 2, 3].map((i) => (
              <div
                key={i}
                className="h-10 animate-pulse rounded-md bg-secondary"
              />
            ))}
          </div>
        )}
        {!isLoading && providers.length === 0 && (
          <p className="py-4 text-center text-xs text-muted-foreground">
            No feedback data yet. Rate findings with thumbs up/down to build
            provider reliability stats.
          </p>
        )}
        {providers.map((p) => (
          <div key={p.source}>
            <div className="mb-1 flex items-center justify-between text-xs">
              <span className="font-medium capitalize">{p.source}</span>
              <span className="text-muted-foreground">
                {p.accuracy_pct.toFixed(0)}% ({p.positive}/{p.total})
              </span>
            </div>
            <Progress value={p.accuracy_pct} className="h-1.5" />
          </div>
        ))}
      </CardContent>
    </Card>
  );
}
