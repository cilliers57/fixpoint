"use client";

import * as React from "react";

import { ListChecksIcon, PlayIcon } from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { ScannerRun, ScannerTool, ScannerToolInfo } from "@/lib/types";

import { ScannerWizard } from "./_components/scanner-wizard";

const RUNS_COLUMN_COUNT = 6;

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString(intlLocale, {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

// One inline form per tool, shaped by what it actually needs (server/scanners.go's
// scannerTool.Needs* flags) — a repo-based scanner asks for repo_url/branch, a
// target-based one just a URL, and so on. Mirrors tickets-table.tsx's
// RemediateForm: a plain inline form, not a modal, since there's only ever one
// relevant field set per tool.
function ScannerRunForm({
  tool,
  onSubmit,
  submitting,
}: {
  tool: ScannerToolInfo;
  onSubmit: (fields: {
    repo_url?: string;
    branch?: string;
    target_url?: string;
    image?: string;
    schema_url?: string;
  }) => void;
  submitting: boolean;
}) {
  const [repoUrl, setRepoUrl] = React.useState("");
  const [branch, setBranch] = React.useState("");
  const [targetURL, setTargetURL] = React.useState("");
  const [image, setImage] = React.useState("");
  const [schemaURL, setSchemaURL] = React.useState("");

  // AND, not OR: a tool can need more than one of these at once (Dockle
  // needs both a repo and an image), so every applicable field must be
  // filled, not just any one of them.
  const ready =
    (!tool.needs_repo || repoUrl.trim() !== "") &&
    (!tool.needs_target || targetURL.trim() !== "") &&
    (!tool.needs_image || image.trim() !== "") &&
    (!tool.needs_schema || schemaURL.trim() !== "");

  function submit() {
    onSubmit({
      repo_url: tool.needs_repo ? repoUrl.trim() : undefined,
      branch: tool.needs_repo ? branch.trim() || undefined : undefined,
      target_url: tool.needs_target ? targetURL.trim() : undefined,
      image: tool.needs_image ? image.trim() : undefined,
      schema_url: tool.needs_schema ? schemaURL.trim() : undefined,
    });
  }

  return (
    <div className="flex flex-col gap-2">
      {tool.needs_repo && (
        <div className="flex gap-2">
          <Input
            value={repoUrl}
            onChange={(e) => setRepoUrl(e.target.value)}
            placeholder={t("github.com/owner/repo")}
            className="h-8 flex-1"
          />
          <Input
            value={branch}
            onChange={(e) => setBranch(e.target.value)}
            placeholder={t("Branch")}
            className="h-8 w-24"
          />
        </div>
      )}
      {tool.needs_target && (
        <Input
          value={targetURL}
          onChange={(e) => setTargetURL(e.target.value)}
          placeholder={t("Authorized target URL")}
          className="h-8"
        />
      )}
      {tool.needs_image && (
        <Input
          value={image}
          onChange={(e) => setImage(e.target.value)}
          placeholder={t("Image, e.g. acme/widget:latest")}
          className="h-8"
        />
      )}
      {tool.needs_schema && (
        <Input
          value={schemaURL}
          onChange={(e) => setSchemaURL(e.target.value)}
          placeholder={t("Schema path or URL")}
          className="h-8"
        />
      )}
      <Button size="sm" className="h-8 w-full" disabled={!ready || submitting} onClick={submit}>
        <PlayIcon data-icon="inline-start" className="size-3.5" />
        {submitting ? t("Starting…") : t("Run")}
      </Button>
    </div>
  );
}

// Makes tickets/0001-0009's nine scanner packages triggerable and pollable
// from the UI instead of only callable from Go (server/scanners.go). Each
// run is fire-and-forget on the backend; this page polls the run list the
// same way deploy-monitor's page polls deployments.
export default function ScannersPage() {
  const [tools, setTools] = React.useState<ScannerToolInfo[] | null>(null);
  const [runs, setRuns] = React.useState<ScannerRun[]>([]);
  const [runsLoaded, setRunsLoaded] = React.useState(false);
  const [submitting, setSubmitting] = React.useState<Record<string, boolean>>({});
  const [wizardOpen, setWizardOpen] = React.useState(false);

  React.useEffect(() => {
    api
      .scannerTools()
      .then(setTools)
      .catch(() => setTools([]));
  }, []);

  const loadRuns = React.useCallback(async () => {
    try {
      const items = await api.scannerRuns();
      setRuns(items);
      setRunsLoaded(true);
    } catch {
      // keep showing the last good list on a transient poll failure
    }
  }, []);

  React.useEffect(() => {
    void loadRuns();
    return setVisibleInterval(loadRuns, 4000);
  }, [loadRuns]);

  async function startRun(
    tool: ScannerTool,
    fields: { repo_url?: string; branch?: string; target_url?: string; image?: string; schema_url?: string },
  ) {
    setSubmitting((cur) => ({ ...cur, [tool]: true }));
    try {
      await api.runScanner(tool, fields);
      toast.success(t("Scan started"));
      void loadRuns();
    } catch (err) {
      toast.error(t("Failed to start scan: {error}", { error: (err as Error).message }));
    } finally {
      setSubmitting((cur) => ({ ...cur, [tool]: false }));
    }
  }

  const toolsByTier: ScannerToolInfo[][] = [[], [], []];
  for (const tool of tools ?? []) toolsByTier[tool.intrusiveness]?.push(tool);
  const tierInfo = [
    { title: t("Passive scans"), description: t("Reads only — never touches a live target.") },
    { title: t("Verifying scans"), description: t("Makes live, non-mutating requests.") },
    {
      title: t("Active scans"),
      description: t("Can change target state — use only against targets you are authorized to test."),
    },
  ];

  return (
    <div className="flex flex-col gap-4 p-4 md:p-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h1 className="font-semibold text-2xl tracking-tight">{t("Scanners")}</h1>
          <p className="text-muted-foreground text-sm">
            {t(
              "Nine external security tools, each feeding the same ticket pipeline as FIXPOINT's own findings. A scanner marked unavailable has no binary on this server and will fail immediately if run.",
            )}
          </p>
        </div>
        <Button variant="outline" className="shrink-0" onClick={() => setWizardOpen(true)}>
          <ListChecksIcon data-icon="inline-start" className="size-3.5" />
          {t("Run multiple scanners")}
        </Button>
      </div>

      {tools === null ? (
        <div className="flex min-h-36 items-center justify-center">
          <Spinner />
        </div>
      ) : (
        <div className="flex flex-col gap-6">
          {toolsByTier.map(
            (group, tier) =>
              group.length > 0 && (
                <div key={tierInfo[tier].title} className="flex flex-col gap-3">
                  <div>
                    <h2 className="font-medium text-sm">{tierInfo[tier].title}</h2>
                    <p className="text-muted-foreground text-xs">{tierInfo[tier].description}</p>
                  </div>
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
                    {group.map((tool) => (
                      <Card key={tool.tool} className="gap-3">
                        <CardHeader>
                          <CardTitle className="flex items-center justify-between text-base">
                            {tool.label}
                            <Badge variant={tool.available ? "default" : "secondary"} className="font-normal">
                              {tool.available ? t("Installed") : t("Not installed")}
                            </Badge>
                          </CardTitle>
                          <CardDescription>
                            {[
                              tool.needs_repo && t("Scans a cloned repository"),
                              tool.needs_target && t("Scans a live target URL"),
                              tool.needs_image && t("Lints a built container image"),
                              tool.needs_schema && t("Fuzzes an OpenAPI/GraphQL schema"),
                            ]
                              .filter(Boolean)
                              .join(" + ")}
                          </CardDescription>
                        </CardHeader>
                        <CardContent>
                          <ScannerRunForm
                            tool={tool}
                            submitting={!!submitting[tool.tool]}
                            onSubmit={(fields) => startRun(tool.tool, fields)}
                          />
                        </CardContent>
                      </Card>
                    ))}
                  </div>
                </div>
              ),
          )}
        </div>
      )}

      <Card className="gap-0 py-0">
        <CardHeader className="py-4">
          <CardTitle className="text-base">{t("Recent runs")}</CardTitle>
        </CardHeader>
        <CardContent className="px-0">
          {!runsLoaded ? (
            <div className="flex min-h-36 items-center justify-center">
              <Spinner />
            </div>
          ) : (
            <Table className="min-w-[48rem] table-fixed">
              <TableHeader>
                <TableRow>
                  <TableHead className="w-32">{t("Tool")}</TableHead>
                  <TableHead className="w-28">{t("Status")}</TableHead>
                  <TableHead>{t("Target")}</TableHead>
                  <TableHead className="w-20 text-right">{t("Findings")}</TableHead>
                  <TableHead className="w-36">{t("Started")}</TableHead>
                  <TableHead>{t("Error")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {runs.map((run) => (
                  <TableRow key={run.id}>
                    <TableCell className="font-medium">{run.tool}</TableCell>
                    <TableCell>
                      <StatusBadge domain="remediationRun" value={run.status} dot />
                    </TableCell>
                    <TableCell className="truncate text-muted-foreground text-xs">
                      {run.repo_url || run.target_url || run.image || run.schema_url}
                    </TableCell>
                    <TableCell className="text-right tabular-nums">{run.findings_count}</TableCell>
                    <TableCell className="text-muted-foreground text-xs">
                      {run.started_at ? fmtTime(run.started_at) : fmtTime(run.created_at)}
                    </TableCell>
                    <TableCell className="truncate text-destructive text-xs">{run.error}</TableCell>
                  </TableRow>
                ))}
                {runs.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={RUNS_COLUMN_COUNT} className="py-12 text-center text-muted-foreground text-sm">
                      {t("No scans run yet.")}
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <ScannerWizard
        tools={tools ?? []}
        open={wizardOpen}
        onOpenChange={setWizardOpen}
        onLaunched={() => void loadRuns()}
      />
    </div>
  );
}
