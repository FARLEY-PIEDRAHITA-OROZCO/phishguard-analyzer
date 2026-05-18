"use client";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import type { AnalyzedURL } from "@/types";
import { ExternalLink, Globe, Link2, ShieldOff } from "lucide-react";

interface URLListProps {
  urls: AnalyzedURL[];
}

export function URLList({ urls }: URLListProps) {
  const suspicious = urls.filter((u) => u.is_suspicious);

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center justify-between">
          <span>Extracted URLs</span>
          <Badge variant={suspicious.length > 0 ? "destructive" : "secondary"}>
            {suspicious.length} suspicious / {urls.length} total
          </Badge>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        {urls.length === 0 && (
          <div className="flex flex-col items-center justify-center py-8 text-muted-foreground">
            <Link2 className="mb-2 h-8 w-8" />
            <p className="text-sm">No URLs extracted</p>
          </div>
        )}
        {urls.map((url) => (
          <div
            key={url.id}
            className="rounded-lg border border-border/50 p-3 transition-all duration-200 hover:border-border"
          >
            <div className="flex items-start gap-3">
              <div className="mt-1">
                {url.is_suspicious ? (
                  <ShieldOff className="h-4 w-4 text-threat-high" />
                ) : (
                  <ExternalLink className="h-4 w-4 text-muted-foreground" />
                )}
              </div>
              <div className="flex-1 min-w-0">
                <p className="text-sm font-medium truncate">
                  {url.original_url}
                </p>
                <div className="mt-1 flex flex-wrap items-center gap-2">
                  {url.domain && (
                    <span className="text-xs text-muted-foreground flex items-center gap-1">
                      <Globe className="h-3 w-3" />
                      {url.domain}
                    </span>
                  )}
                  {url.tld && (
                    <Badge variant="outline" className="text-[10px]">
                      .{url.tld}
                    </Badge>
                  )}
                  {url.is_shortened && (
                    <Badge variant="low" className="text-[10px]">
                      Shortened
                    </Badge>
                  )}
                  {url.has_punycode && (
                    <Badge variant="high" className="text-[10px]">
                      Punycode
                    </Badge>
                  )}
                  {url.has_homoglyph && (
                    <Badge variant="critical" className="text-[10px]">
                      Homoglyph
                    </Badge>
                  )}
                  {url.is_typosquatted && (
                    <Badge variant="high" className="text-[10px]">
                      Typosquatting
                    </Badge>
                  )}
                </div>
                {url.risk_score !== null && (
                  <div className="mt-2 flex items-center gap-2">
                    <Progress
                      value={url.risk_score}
                      variant="risk"
                      className="h-1.5 flex-1"
                    />
                    <span className="text-xs text-muted-foreground">
                      {url.risk_score.toFixed(0)}%
                    </span>
                  </div>
                )}
              </div>
            </div>
          </div>
        ))}
      </CardContent>
    </Card>
  );
}
