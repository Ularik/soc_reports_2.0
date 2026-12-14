export default function Field({
  label,
  htmlFor,
  error,
  wide,
  hint,
  children,
}: {
  label: string;
  htmlFor?: string;
  error?: string;
  wide?: boolean;
  hint?: string;
  children: React.ReactNode;
}) {
  return (
    <div className={`field${wide ? ' span-2' : ''}${error ? ' has-error' : ''}`}>
      <label htmlFor={htmlFor}>{label}</label>
      {children}
      {hint && !error && <div className="hint">{hint}</div>}
      {error && <div className="field-error">{error}</div>}
    </div>
  );
}
