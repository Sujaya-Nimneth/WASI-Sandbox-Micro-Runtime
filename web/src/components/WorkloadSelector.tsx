import React, { useRef, useState } from 'react';
import { AlertTriangle, Cpu, FileCode2, ShieldAlert, Upload } from 'lucide-react';
import { validateWasmFile, RunTarget } from '../lib/sandboxClient';
import { PresetMetadata } from '../types/sandbox';

interface WorkloadSelectorProps {
  presets: PresetMetadata[];
  selectedTarget: RunTarget | null;
  onSelectPreset: (preset: PresetMetadata) => void;
  onSelectUpload: (fileName: string, bytes: Uint8Array) => void;
}

export const WorkloadSelector: React.FC<WorkloadSelectorProps> = ({
  presets,
  selectedTarget,
  onSelectPreset,
  onSelectUpload,
}) => {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [dragging, setDragging] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploadedInfo, setUploadedInfo] = useState<{ name: string; size: number } | null>(null);

  const workloads = presets.filter((p) => p.category === 'workload');
  const redteam = presets.filter((p) => p.category !== 'workload');

  const handleFile = async (file: File | undefined) => {
    if (!file) return;
    setUploadError(null);
    const result = await validateWasmFile(file);
    if (!result.valid) {
      setUploadError(result.error);
      return;
    }
    setUploadedInfo({ name: file.name, size: result.bytes.byteLength });
    onSelectUpload(file.name, result.bytes);
  };

  const renderPresetButton = (preset: PresetMetadata) => {
    const isActive =
      selectedTarget?.kind === 'preset' && selectedTarget.presetId === preset.id;
    const isRedteam = preset.category !== 'workload';

    return (
      <button
        key={preset.id}
        type="button"
        onClick={() => {
          setUploadError(null);
          onSelectPreset(preset);
        }}
        className={`w-full rounded-lg border p-2.5 text-left transition ${
          isActive
            ? isRedteam
              ? 'border-rose-500/70 bg-rose-950/30 shadow-sm shadow-rose-950/40'
              : 'border-cyan-500/70 bg-cyan-950/30 shadow-sm shadow-cyan-950/40'
            : 'border-slate-800 bg-slate-900/60 hover:border-slate-700 hover:bg-slate-900'
        }`}
      >
        <div className="flex items-center justify-between gap-2">
          <span className="truncate text-xs font-semibold text-slate-100">
            {preset.name}
          </span>
          <span
            className={`shrink-0 rounded px-1.5 py-0.5 font-mono text-[10px] font-medium ${
              preset.wasi_version === '0.3'
                ? 'bg-violet-500/20 text-violet-300 border border-violet-500/30'
                : 'bg-sky-500/15 text-sky-300 border border-sky-500/30'
            }`}
          >
            WASI {preset.wasi_version}
          </span>
        </div>
        <p className="mt-1 line-clamp-2 text-[11px] leading-relaxed text-slate-400">
          {preset.description}
        </p>
        <div className="mt-1.5 flex items-center justify-between font-mono text-[10px] text-slate-500">
          <span>{(preset.size_bytes / 1024).toFixed(1)} KiB</span>
          <span>#{preset.sha256.slice(0, 8)}</span>
        </div>
      </button>
    );
  };

  return (
    <div className="space-y-4">
      <div>
        <div className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold tracking-wider text-cyan-400 uppercase">
          <Cpu className="h-3.5 w-3.5" />
          <span>Built-In Workloads</span>
        </div>
        <div className="space-y-1.5">{workloads.map(renderPresetButton)}</div>
      </div>

      <div>
        <div className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold tracking-wider text-rose-400 uppercase">
          <ShieldAlert className="h-3.5 w-3.5" />
          <span>Red-Team Exploits</span>
        </div>
        <div className="space-y-1.5">{redteam.map(renderPresetButton)}</div>
      </div>

      <div>
        <div className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold tracking-wider text-slate-300 uppercase">
          <FileCode2 className="h-3.5 w-3.5" />
          <span>Custom .wasm Component</span>
        </div>
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragging(false);
            void handleFile(e.dataTransfer.files[0]);
          }}
          onClick={() => inputRef.current?.click()}
          role="button"
          tabIndex={0}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              inputRef.current?.click();
            }
          }}
          className={`cursor-pointer rounded-lg border border-dashed p-3 text-center transition ${
            dragging
              ? 'border-cyan-400 bg-cyan-950/30'
              : selectedTarget?.kind === 'upload'
                ? 'border-emerald-500/70 bg-emerald-950/20'
                : 'border-slate-700 bg-slate-900/40 hover:border-slate-600'
          }`}
        >
          <input
            ref={inputRef}
            type="file"
            accept=".wasm,application/wasm"
            aria-label="Upload custom .wasm component"
            className="hidden"
            onChange={(e) => void handleFile(e.target.files?.[0])}
          />
          <Upload className="mx-auto h-4 w-4 text-slate-400" />
          <p className="mt-1.5 text-xs font-medium text-slate-200">
            Drop `.wasm` or click to browse
          </p>
          <p className="mt-0.5 text-[11px] text-slate-500">
            WASI 0.2 / 0.3 component · max 5 MiB · zero server compilation
          </p>
          {uploadedInfo && selectedTarget?.kind === 'upload' && (
            <p className="mt-1.5 truncate rounded bg-emerald-500/15 px-2 py-0.5 font-mono text-[11px] text-emerald-300">
              Loaded: {uploadedInfo.name} ({(uploadedInfo.size / 1024).toFixed(1)} KiB)
            </p>
          )}
        </div>
        {uploadError && (
          <div
            role="alert"
            className="mt-2 flex items-start gap-1.5 rounded-md border border-rose-500/40 bg-rose-950/40 p-2 text-[11px] text-rose-200"
          >
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" />
            <span>{uploadError}</span>
          </div>
        )}
      </div>
    </div>
  );
};
