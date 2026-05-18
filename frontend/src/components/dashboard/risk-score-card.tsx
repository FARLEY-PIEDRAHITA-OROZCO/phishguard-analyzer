"use client";

import { Card, CardContent } from "@/components/ui/card";
import { InfoTooltip } from "@/components/ui";
import { Progress } from "@/components/ui/progress";
import { cn } from "@/lib/utils";
import { motion } from "framer-motion";

interface RiskScoreCardProps {
  score: number;
  level: string;
  label: string;
  confidence?: number;
  className?: string;
}

export function RiskScoreCard({
  score,
  level,
  label,
  confidence,
  className,
}: RiskScoreCardProps) {
  const getColor = () => {
    if (level === "critical") return "text-threat-critical";
    if (level === "high") return "text-threat-high";
    if (level === "medium") return "text-threat-medium";
    if (level === "low") return "text-threat-low";
    return "text-threat-safe";
  };

  const getGlowClass = () => {
    if (level === "critical" || level === "high") return "glow-destructive";
    return "glow";
  };

  return (
    <motion.div
      initial={{ opacity: 0, scale: 0.9 }}
      animate={{ opacity: 1, scale: 1 }}
      transition={{ duration: 0.5 }}
      className={className}
    >
      <Card className={cn("relative overflow-hidden", getGlowClass())}>
        <CardContent className="p-6">
          <div className="flex items-center justify-between">
            <div>
              <div className="flex items-center gap-1.5">
                <p className="text-sm text-muted-foreground">Risk Score</p>
                <InfoTooltip
                  content={
                    <div className="space-y-1.5">
                      <p>
                        The overall risk score (0-100) calculated by our
                        weighted scoring engine. Scores aggregate findings from
                        all analysis modules:
                      </p>
                      <ul className="list-disc pl-3 space-y-0.5">
                        <li>Header authentication (SPF/DKIM/DMARC)</li>
                        <li>URL phishing indicators</li>
                        <li>DNS record validations</li>
                        <li>Sender reputation analysis</li>
                        <li>Attachment scanning</li>
                        <li>Threat intelligence matches</li>
                      </ul>
                      <p className="pt-1">
                        <span className="font-semibold">Safe</span> (0-9) ·{" "}
                        <span className="font-semibold">Low</span> (10-24) ·{" "}
                        <span className="font-semibold">Medium</span> (25-49) ·{" "}
                        <span className="font-semibold">High</span> (50-79) ·{" "}
                        <span className="font-semibold">Critical</span> (80-100)
                      </p>
                    </div>
                  }
                  side="right"
                />
              </div>
              <motion.p
                className={cn("text-4xl font-bold", getColor())}
                initial={{ opacity: 0, y: 20 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.5, delay: 0.2 }}
              >
                {score.toFixed(0)}
              </motion.p>
              <span className="text-sm text-muted-foreground">/ 100</span>
            </div>
            <div className="text-right">
              <motion.div
                className={cn(
                  "rounded-full px-3 py-1 text-xs font-semibold",
                  `risk-${level}-bg`,
                  getColor(),
                )}
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                transition={{ delay: 0.3 }}
              >
                {label}
              </motion.div>
              {confidence && (
                <p className="mt-1 text-xs text-muted-foreground">
                  {Math.round(confidence * 100)}% confidence
                </p>
              )}
            </div>
          </div>

          <div className="mt-4">
            <Progress value={score} variant="risk" className="h-2.5" />
          </div>

          <div className="mt-4 flex justify-between text-xs text-muted-foreground">
            <span>Safe</span>
            <span>Moderate</span>
            <span>Critical</span>
          </div>
        </CardContent>
      </Card>
    </motion.div>
  );
}
