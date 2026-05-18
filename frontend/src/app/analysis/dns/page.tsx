"use client";

import { DNSForm } from "@/components/analysis";
import { Button } from "@/components/ui/button";
import { ArrowLeft } from "lucide-react";
import Link from "next/link";

export default function DNSPage() {
  return (
    <div className="space-y-6">
      <div className="flex items-center gap-4">
        <Link href="/dashboard">
          <Button variant="ghost" size="icon">
            <ArrowLeft className="h-4 w-4" />
          </Button>
        </Link>
        <div>
          <h1 className="text-xl font-bold tracking-tight">DNS Validator</h1>
          <p className="text-sm text-muted-foreground">
            Check SPF, DKIM, DMARC, and MX records for any domain
          </p>
        </div>
      </div>

      <DNSForm />
    </div>
  );
}
