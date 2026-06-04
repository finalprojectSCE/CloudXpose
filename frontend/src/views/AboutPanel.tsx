import React, { useEffect, useRef, useState } from "react";

const RevealOnScroll = ({
  children,
  className = "",
  delayMs = 0,
}: {
  children: React.ReactNode;
  className?: string;
  delayMs?: number;
}) => {
  const ref = useRef<HTMLDivElement | null>(null);
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    if (!ref.current) return;
    const node = ref.current;
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            setVisible(true);
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.15 }
    );
    observer.observe(node);
    return () => observer.disconnect();
  }, []);

  return (
    <div
      ref={ref}
      className={className}
      style={{
        opacity: visible ? 1 : 0,
        transform: visible ? "translateY(0px)" : "translateY(24px)",
        transition: `opacity 700ms ease ${delayMs}ms, transform 700ms ease ${delayMs}ms`,
      }}
    >
      {children}
    </div>
  );
};

const LinkedInIcon = ({ className = "w-4 h-4" }: { className?: string }) => (
  <svg
    className={className}
    viewBox="0 0 24 24"
    fill="currentColor"
    aria-hidden="true"
  >
    <path d="M20.447 20.452h-3.554v-5.569c0-1.328-.027-3.037-1.852-3.037-1.853 0-2.136 1.445-2.136 2.939v5.667H9.352V9h3.414v1.561h.046c.477-.9 1.637-1.852 3.37-1.852 3.601 0 4.268 2.37 4.268 5.455v6.288zM5.337 7.433a2.062 2.062 0 01-2.063-2.065 2.063 2.063 0 112.063 2.065zm1.778 13.019H3.555V9h3.56v11.452zM22.225 0H1.771C.792 0 0 .774 0 1.729v20.542C0 23.227.792 24 1.771 24h20.451C23.2 24 24 23.227 24 22.271V1.729C24 .774 23.2 0 22.222 0h.003z" />
  </svg>
);

const GithubIcon = ({ className = "w-4 h-4" }: { className?: string }) => (
  <svg
    className={className}
    viewBox="0 0 24 24"
    fill="currentColor"
    aria-hidden="true"
  >
    <path d="M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12" />
  </svg>
);

const MailIcon = ({ className = "w-4 h-4" }: { className?: string }) => (
  <svg
    className={className}
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth="2"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <rect x="3" y="5" width="18" height="14" rx="2" />
    <path d="m3 7 9 6 9-6" />
  </svg>
);

const CapabilityCard = ({
  title,
  description,
  icon,
}: {
  title: string;
  description: string;
  icon: React.ReactNode;
}) => (
  <div className="bg-cyber-900/60 border border-cyber-700 rounded-xl p-5 hover:border-cyber-accent/40 transition-colors h-full">
    <div className="flex items-start gap-3">
      <div className="flex-shrink-0 w-10 h-10 rounded-lg bg-cyber-accent/10 border border-cyber-accent/30 flex items-center justify-center text-cyber-accent">
        {icon}
      </div>
      <div>
        <h5 className="text-cyber-text font-semibold mb-1">{title}</h5>
        <p className="text-sm text-cyber-muted leading-relaxed">{description}</p>
      </div>
    </div>
  </div>
);

const Pill = ({ children }: { children: React.ReactNode }) => (
  <span className="px-3 py-1 text-xs font-mono rounded-full border border-cyber-700 bg-cyber-800/50 text-cyber-muted hover:text-cyber-accent hover:border-cyber-accent/40 transition-colors">
    {children}
  </span>
);

type TeamMember = {
  name: string;
  role: string;
  age: number;
  bio: string;
  extras: string[];
  focus: string[];
  linkedin: string;
  email: string;
  initials: string;
  accent: string;
};

const sharedFocus: string[] = [
  "Cloud Security",
  "Full-Stack Engineering",
  "AWS & S3 Recon",
  "MITRE ATT&CK",
  "Data Visualization",
  "Risk Analytics",
];

const sharedBio =
  "Final-year Software Engineering student. We built every part of CloudXpose together — from the OSINT recon engine and backend pipelines to the risk-scoring logic, dashboards, and analytics — pairing on architecture, code, and review across the entire stack.";

const team: TeamMember[] = [
  {
    name: "Matan Michaeli",
    role: "Co-Founder & Full-Stack Engineer",
    age: 31,
    bio: sharedBio,
    extras: ["Married + 1 sweet child", "Based in Israel"],
    focus: sharedFocus,
    linkedin: "https://www.linkedin.com/in/matan-michaeli/",
    email: "matan2315@gmail.com",
    initials: "MM",
    accent: "from-emerald-500/30 to-cyan-500/20",
  },
  {
    name: "Bar Alon",
    role: "Co-Founder & Full-Stack Engineer",
    age: 25,
    bio: sharedBio,
    extras: ["Based in Israel"],
    focus: sharedFocus,
    linkedin: "https://www.linkedin.com/in/bar-alon/",
    email: "barralonn@gmail.com",
    initials: "BA",
    accent: "from-sky-500/30 to-indigo-500/20",
  },
];

const stats: { label: string; value: string }[] = [
  { label: "Detection stages", value: "7" },
  { label: "Cloud providers", value: "AWS" },
  { label: "Framework", value: "MITRE ATT&CK" },
  { label: "Status", value: "Active R&D" },
];

const milestones: { date: string; title: string; description: string }[] = [
  {
    date: "Stage 1",
    title: "Concept & Research",
    description:
      "Mapped the problem space around publicly exposed cloud assets and defined a discovery + validation + risk-scoring pipeline.",
  },
  {
    date: "Stage 2",
    title: "Recon Engine",
    description:
      "Built the OSINT reconnaissance engine: subdomain enumeration, DNS/CNAME analysis, and S3 bucket discovery.",
  },
  {
    date: "Stage 3",
    title: "Risk & Sensitivity Scoring",
    description:
      "Added severity classification, sensitive-data detection, and MITRE ATT&CK tagging with GreyNoise enrichment.",
  },
  {
    date: "Now",
    title: "Analytics & Evaluation",
    description:
      "Launching the interactive dashboard, geo-mapping of bucket regions, and evaluation against ground-truth datasets.",
  },
];

export default function AboutPanel() {
  return (
    <div className="p-8 max-w-6xl mx-auto space-y-12 animate-fade-in">
      <RevealOnScroll>
        <div className="space-y-4">
          <h2 className="text-4xl md:text-5xl font-bold text-white tracking-tight">
            About{" "}
            <span className="text-transparent bg-clip-text bg-gradient-to-r from-cyber-accent to-blue-500">
              Us
            </span>
          </h2>
          <p className="text-cyber-muted text-lg leading-relaxed max-w-4xl">
            We are two final-year Software Engineering students building{" "}
            <span className="text-cyber-text font-semibold">CloudXpose</span>
            {" "}— a cloud security active-defense platform focused on practical
            discovery, validation, and risk-driven visibility for exposed cloud
            assets. Our goal is to turn noisy recon data into clear, prioritized
            signal that security teams can actually act on.
          </p>
        </div>
      </RevealOnScroll>

      <RevealOnScroll delayMs={60}>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
          {stats.map((s) => (
            <div
              key={s.label}
              className="bg-cyber-800/40 border border-cyber-700 rounded-xl p-4 text-center"
            >
              <div className="text-2xl font-bold text-cyber-accent font-mono">
                {s.value}
              </div>
              <div className="text-xs text-cyber-muted mt-1 uppercase tracking-wider">
                {s.label}
              </div>
            </div>
          ))}
        </div>
      </RevealOnScroll>

      <RevealOnScroll delayMs={80}>
        <div className="bg-gradient-to-br from-cyber-800/60 to-cyber-900/60 border border-cyber-700 rounded-xl p-7 md:p-8 shadow-xl">
          <h3 className="text-xl font-bold text-cyber-text mb-3 flex items-center gap-2">
            <span className="w-1 h-5 bg-cyber-accent rounded-full" />
            Our Shared Vision
          </h3>
          <p className="text-cyber-muted leading-relaxed text-base md:text-lg">
            We both aspire to reach new heights and advance as much as possible
            in the software engineering field, with a strong passion for
            cybersecurity and cloud security. We believe the next generation of
            defensive tooling should be{" "}
            <span className="text-cyber-text font-semibold">
              transparent, evidence-based, and developer-friendly
            </span>
            {" "}— built by engineers, for engineers.
          </p>
        </div>
      </RevealOnScroll>

      <RevealOnScroll delayMs={100}>
        <div className="space-y-5">
          <div>
            <h3 className="text-2xl font-bold text-cyber-text">
              What We're Building
            </h3>
            <p className="text-cyber-muted mt-1">
              Core capabilities shipped across the platform.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <CapabilityCard
              title="OSINT Recon Engine"
              description="Subdomain enumeration, DNS/CNAME chain analysis, and passive S3 bucket discovery from public sources."
              icon={
                <svg
                  className="w-5 h-5"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                >
                  <circle cx="11" cy="11" r="8" />
                  <path d="m21 21-4.3-4.3" />
                </svg>
              }
            />
            <CapabilityCard
              title="Risk & Sensitivity Scoring"
              description="Severity classification (CRITICAL → INFO) with sensitive-data detection across sampled objects and metadata."
              icon={
                <svg
                  className="w-5 h-5"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                >
                  <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                </svg>
              }
            />
            <CapabilityCard
              title="MITRE ATT&CK Tagging"
              description="Every finding is mapped to tactics and techniques so detections are explainable and framework-aligned."
              icon={
                <svg
                  className="w-5 h-5"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                >
                  <path d="M3 3h7v7H3zM14 3h7v7h-7zM14 14h7v7h-7zM3 14h7v7H3z" />
                </svg>
              }
            />
            <CapabilityCard
              title="Threat Enrichment"
              description="GreyNoise-powered IP classification to separate opportunistic internet background noise from targeted activity."
              icon={
                <svg
                  className="w-5 h-5"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                >
                  <path d="M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83M2 12h4M18 12h4M4.93 19.07l2.83-2.83M16.24 7.76l2.83-2.83" />
                </svg>
              }
            />
            <CapabilityCard
              title="Interactive Analytics"
              description="Real-time dashboards, geo-mapping of bucket regions, and drill-down exploration powered by Recharts + D3."
              icon={
                <svg
                  className="w-5 h-5"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                >
                  <path d="M3 3v18h18" />
                  <path d="M7 15l4-4 4 4 5-5" />
                </svg>
              }
            />
            <CapabilityCard
              title="Evaluation Framework"
              description="Ground-truth dataset + metrics pipeline so every change is measured on precision, recall, and runtime."
              icon={
                <svg
                  className="w-5 h-5"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                >
                  <path d="M9 11l3 3L22 4" />
                  <path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11" />
                </svg>
              }
            />
          </div>
        </div>
      </RevealOnScroll>

      <RevealOnScroll delayMs={120}>
        <div className="bg-cyber-800/40 border border-cyber-700 rounded-xl p-7">
          <h3 className="text-xl font-bold text-cyber-text mb-4">Tech Stack</h3>
          <div className="space-y-5">
            <div>
              <h4 className="text-sm font-semibold text-cyber-accent mb-2 uppercase tracking-wider">
                Backend
              </h4>
              <div className="flex flex-wrap gap-2">
                {["Python", "Node.js", "MongoDB", "AWS S3"].map((t) => (
                  <Pill key={t}>{t}</Pill>
                ))}
              </div>
            </div>

            <div>
              <h4 className="text-sm font-semibold text-cyber-accent mb-2 uppercase tracking-wider">
                Frontend
              </h4>
              <div className="flex flex-wrap gap-2">
                {[
                  "React 19",
                  "TypeScript",
                  "Tailwind CSS",
                  "Recharts",
                  "react-simple-maps",
                  "Vite",
                ].map((t) => (
                  <Pill key={t}>{t}</Pill>
                ))}
              </div>
            </div>

            <div>
              <h4 className="text-sm font-semibold text-cyber-accent mb-2 uppercase tracking-wider">
                Other Tools
              </h4>
              <div className="flex flex-wrap gap-2">
                {["MITRE ATT&CK", "GreyNoise"].map((t) => (
                  <Pill key={t}>{t}</Pill>
                ))}
              </div>
            </div>
          </div>
        </div>
      </RevealOnScroll>

      <RevealOnScroll delayMs={140}>
        <div className="space-y-5">
          <div>
            <h3 className="text-2xl font-bold text-cyber-text">Meet the Team</h3>
            <p className="text-cyber-muted mt-1">
              Two co-founders, one codebase — we built every part of this
              project together, end to end.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {team.map((m, i) => (
              <RevealOnScroll key={m.name} delayMs={160 + i * 60}>
                <div className="group relative bg-cyber-900/70 border border-cyber-700 rounded-xl p-7 shadow-lg hover:border-cyber-accent/40 transition-all hover:shadow-cyber-accent/10 h-full">
                  <div
                    className={`absolute inset-0 rounded-xl bg-gradient-to-br ${m.accent} opacity-0 group-hover:opacity-100 transition-opacity pointer-events-none`}
                  />
                  <div className="relative">
                    <div className="flex items-start gap-4 mb-4">
                      <div className="flex-shrink-0 w-14 h-14 rounded-xl bg-gradient-to-br from-cyber-accent to-blue-500 flex items-center justify-center text-white font-bold text-lg shadow-lg">
                        {m.initials}
                      </div>
                      <div className="flex-1">
                        <div className="flex items-start justify-between gap-2 flex-wrap">
                          <h4 className="text-2xl font-bold text-cyber-text">
                            {m.name}
                          </h4>
                          <div className="flex items-center gap-1.5">
                            <span
                              title={`Age ${m.age}`}
                              className="inline-flex items-center gap-1 px-2 py-1 text-[10px] uppercase tracking-wider rounded-full border border-cyber-700 bg-cyber-800/60 text-cyber-muted font-mono"
                            >
                              <span>Age:</span>
                              <span className="text-cyber-accent">{m.age}</span>
                            </span>
                            <span className="px-2.5 py-1 text-[10px] uppercase tracking-wider rounded-full border border-cyber-accent/40 text-cyber-accent font-mono">
                              Co-Founder
                            </span>
                          </div>
                        </div>
                        <p className="text-sm text-cyber-accent mt-1">
                          {m.role}
                        </p>
                      </div>
                    </div>

                    <p className="text-cyber-muted leading-relaxed text-sm mb-4">
                      {m.bio}
                    </p>

                    <div className="mb-5">
                      <div className="text-[10px] uppercase tracking-wider text-cyber-muted mb-2">
                        Focus Areas
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {m.focus.map((f) => (
                          <span
                            key={f}
                            className="px-2 py-0.5 text-[11px] rounded-md bg-cyber-accent/10 border border-cyber-accent/30 text-cyber-accent font-mono"
                          >
                            {f}
                          </span>
                        ))}
                      </div>
                    </div>

                    <div className="flex flex-wrap gap-2">
                      <a
                        href={m.linkedin}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#0A66C2] hover:bg-[#0a5bae] text-white text-sm font-medium transition-colors shadow-md"
                      >
                        <LinkedInIcon className="w-4 h-4" />
                        Connect on LinkedIn
                      </a>
                      <a
                        href={`mailto:${m.email}`}
                        className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-cyber-700 bg-cyber-800/60 hover:border-cyber-accent/40 hover:text-cyber-accent text-cyber-text text-sm transition-colors"
                      >
                        <MailIcon className="w-4 h-4" />
                        {m.email}
                      </a>
                    </div>
                  </div>
                </div>
              </RevealOnScroll>
            ))}
          </div>
        </div>
      </RevealOnScroll>

      <RevealOnScroll delayMs={240}>
        <div className="relative bg-cyber-900/70 border border-cyber-700 rounded-xl p-7 md:p-8 shadow-lg overflow-hidden">
          <div className="absolute inset-0 pointer-events-none rounded-xl" style={{ boxShadow: "inset 0 0 60px -20px rgba(251,191,36,0.06)" }} />
          <h3 className="text-xl font-bold text-cyber-text mb-5 flex items-center gap-3">
            <span className="flex-shrink-0 w-9 h-9 rounded-lg bg-amber-500/10 border border-amber-500/30 flex items-center justify-center text-amber-400 shadow-[0_0_12px_-2px_rgba(251,191,36,0.35)]">
              <svg className="w-4 h-4" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                <path d="M12 2l3.09 6.26L22 9.27l-5 4.87 1.18 6.88L12 17.77l-6.18 3.25L7 14.14 2 9.27l6.91-1.01L12 2z" />
              </svg>
            </span>
            <span className="text-transparent bg-clip-text bg-gradient-to-r from-amber-300 via-yellow-400 to-amber-500">
              Acknowledgments &amp; Special Thanks
            </span>
          </h3>
          <div className="space-y-4 text-cyber-muted leading-relaxed text-base">
            <p>
              We would like to express our deepest gratitude to our Project Supervisor,{" "}
              <span className="text-cyber-text font-semibold">Ms. Alona Kutsyy</span>
              , for her invaluable guidance, technical insights, and continuous support throughout the development of this platform.
            </p>
            <p>
              A special and honorable mention goes to the supporting team from the{" "}
              <span className="inline-flex items-baseline gap-1.5 text-cyber-text font-semibold">
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-cyber-accent/10 border border-cyber-accent/25 text-cyber-accent font-mono text-sm">
                  <svg className="w-3 h-3 flex-shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                  </svg>
                  Israel National Cyber Directorate (INCD)
                </span>
              </span>
              . Their professional backing, industry perspectives, and encouragement were instrumental in elevating this project to an{" "}
              <span className="text-cyber-text font-semibold">enterprise-grade security standard</span>.
            </p>
          </div>
        </div>
      </RevealOnScroll>

      <RevealOnScroll delayMs={180}>
        <div className="space-y-5">
          <div>
            <h3 className="text-2xl font-bold text-cyber-text">Our Journey</h3>
            <p className="text-cyber-muted mt-1">
              From research to a working active-defense platform.
            </p>
          </div>

          <div className="relative pl-6 md:pl-8">
            <div className="absolute left-2 md:left-3 top-2 bottom-2 w-px bg-gradient-to-b from-cyber-accent via-cyber-700 to-transparent" />
            <div className="space-y-5">
              {milestones.map((m, i) => (
                <div key={m.title} className="relative">
                  <div
                    className={`absolute -left-[18px] md:-left-[22px] top-2 w-3 h-3 rounded-full border-2 ${
                      i === milestones.length - 1
                        ? "bg-cyber-accent border-cyber-accent animate-pulse"
                        : "bg-cyber-900 border-cyber-accent"
                    }`}
                  />
                  <div className="bg-cyber-800/40 border border-cyber-700 rounded-xl p-5 hover:border-cyber-accent/40 transition-colors">
                    <div className="flex items-center gap-2 mb-1">
                      <span className="text-xs font-mono text-cyber-accent uppercase tracking-wider">
                        {m.date}
                      </span>
                    </div>
                    <h5 className="text-cyber-text font-semibold mb-1">
                      {m.title}
                    </h5>
                    <p className="text-sm text-cyber-muted leading-relaxed">
                      {m.description}
                    </p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </RevealOnScroll>

      <RevealOnScroll delayMs={220}>
        <div className="bg-gradient-to-br from-cyber-accent/10 via-cyber-800/40 to-blue-500/10 border border-cyber-accent/30 rounded-xl p-7 md:p-8 text-center">
          <h3 className="text-2xl font-bold text-cyber-text mb-2">
            Let's Connect
          </h3>
          <p className="text-cyber-muted mb-5 max-w-2xl mx-auto">
            Interested in the project, collaboration, internships, or just want
            to talk cloud security? Reach out — we'd love to hear from you.
          </p>
          <div className="flex flex-wrap items-center justify-center gap-3">
            <a
              href="https://www.linkedin.com/in/matan-michaeli/"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-cyber-700 bg-cyber-900/60 hover:border-cyber-accent/40 hover:text-cyber-accent text-cyber-text text-sm transition-colors"
            >
              <LinkedInIcon /> Matan
            </a>
            <a
              href="https://www.linkedin.com/in/bar-alon/"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-cyber-700 bg-cyber-900/60 hover:border-cyber-accent/40 hover:text-cyber-accent text-cyber-text text-sm transition-colors"
            >
              <LinkedInIcon /> Bar
            </a>
            <a
              href="mailto:matan2315@gmail.com"
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-cyber-700 bg-cyber-900/60 hover:border-cyber-accent/40 hover:text-cyber-accent text-cyber-text text-sm transition-colors"
            >
              <MailIcon /> matan2315@gmail.com
            </a>
            <a
              href="mailto:barralonn@gmail.com"
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-cyber-700 bg-cyber-900/60 hover:border-cyber-accent/40 hover:text-cyber-accent text-cyber-text text-sm transition-colors"
            >
              <MailIcon /> barralonn@gmail.com
            </a>
            <span className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-cyber-700 bg-cyber-900/60 text-cyber-muted text-sm">
              <GithubIcon /> Repo on request
            </span>
          </div>
        </div>
      </RevealOnScroll>

    </div>
  );
}
