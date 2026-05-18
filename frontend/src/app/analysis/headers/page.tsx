"use client";

import { HeadersForm } from "@/components/analysis";
import { Button } from "@/components/ui/button";
import { ArrowLeft } from "lucide-react";
import Link from "next/link";

export default function HeadersPage() {
  return (
    <div className="space-y-6">
      <div className="flex items-center gap-4">
        <Link href="/dashboard">
          <Button variant="ghost" size="icon">
            <ArrowLeft className="h-4 w-4" />
          </Button>
        </Link>
        <div>
          <h1 className="text-xl font-bold tracking-tight">Analyze Headers</h1>
          <p className="text-sm text-muted-foreground">
            Paste raw email headers for security analysis
          </p>
        </div>
      </div>

      <HeadersForm />
    </div>
  );
}
