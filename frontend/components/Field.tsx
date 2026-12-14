export default function Field({
  label,
  htmlFor,
  error,
  wide,
  hint,
  required,
  children,
}: {
  label: string;
  htmlFor?: string;
  error?: string;
  wide?: boolean;
  hint?: string;
  required?: boolean;
  children: React.ReactNode;
}) {
  return (
    <div className={`field${wide ? ' span-2' : ''}${error ? ' has-error' : ''}`}>
      <label htmlFor={htmlFor}>
        {label}
        {required && <span className="required-mark" aria-hidden="true"> *</span>}
      </label>
      {children}
      {hint && !error && <div className="hint">{hint}</div>}
      {error && <div className="field-error">{error}</div>}
    </div>
  );
}
