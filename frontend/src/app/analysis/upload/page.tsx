"use client";

import { UploadForm } from "@/components/analysis";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { ArrowLeft, FileText, Shield } from "lucide-react";
import Link from "next/link";

export default function UploadPage() {
  return (
    <div className="space-y-6">
      <div className="flex items-center gap-4">
        <Link href="/dashboard">
          <Button variant="ghost" size="icon">
            <ArrowLeft className="h-4 w-4" />
          </Button>
        </Link>
        <div>
          <h1 className="text-xl font-bold tracking-tight">Upload Email</h1>
          <p className="text-sm text-muted-foreground">
            Analyze an email file for phishing indicators
          </p>
        </div>
      </div>

      <UploadForm />

      <div className="grid gap-4 md:grid-cols-3">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center gap-2 text-sm">
              <Shield className="h-4 w-4 text-primary" />
              Header Analysis
            </CardTitle>
            <CardDescription className="text-xs">
              SPF, DKIM, DMARC validation and header forgery detection
            </CardDescription>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center gap-2 text-sm">
              <FileText className="h-4 w-4 text-primary" />
              URL Intelligence
            </CardTitle>
            <CardDescription className="text-xs">
              Extract URLs, detect phishing, punycode, and homoglyphs
            </CardDescription>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center gap-2 text-sm">
              <Shield className="h-4 w-4 text-primary" />
              Threat Scoring
            </CardTitle>
            <CardDescription className="text-xs">
              Comprehensive risk assessment with weighted scoring
            </CardDescription>
          </CardHeader>
        </Card>
      </div>
    </div>
  );
}
