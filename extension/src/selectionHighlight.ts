/**
 * Selected-finding highlight bookkeeping (M7 refinement).
 *
 * Native diagnostics already draw the severity underline.  This tracker adds
 * exactly one extra, theme-aware emphasis while a finding is selected, and owns
 * the clear paths so a highlight cannot survive a rescan, a cancellation, an
 * edit to the same document, a switch to another editor or disposal.
 *
 * The editor and range types are generic, so the state machine is tested with
 * plain fakes and the extension passes `vscode.TextEditor` / `vscode.Range`.
 */

export interface HighlightHost<TEditor, TRange> {
  /** Stable document identity for an editor. */
  uriOf(editor: TEditor): string;
  /** Paint one range, or clear the decoration when `range` is null. */
  paint(editor: TEditor, range: TRange | null): void;
}

export class SelectionHighlights<TEditor, TRange> {
  private editor: TEditor | undefined;
  private uri: string | undefined;

  constructor(private readonly host: HighlightHost<TEditor, TRange>) {}

  /** Replace any previous highlight with `range` in `editor`. */
  show(editor: TEditor, range: TRange): void {
    this.clear();
    this.editor = editor;
    this.uri = this.host.uriOf(editor);
    this.host.paint(editor, range);
  }

  /** Remove the highlight, if one exists.  Idempotent. */
  clear(): void {
    if (this.editor !== undefined) {
      this.host.paint(this.editor, null);
    }
    this.editor = undefined;
    this.uri = undefined;
  }

  /** Clear when the user moves to a different document. */
  handleActiveEditorChange(editor: TEditor | null): void {
    if (this.editor === undefined) {
      return;
    }
    const nextUri = editor === null ? undefined : this.host.uriOf(editor);
    if (nextUri !== this.uri) {
      this.clear();
    }
  }

  /** Clear when the highlighted document changes, because the range is stale. */
  handleDocumentChange(uri: string): void {
    if (this.uri !== undefined && this.uri === uri) {
      this.clear();
    }
  }

  get activeUri(): string | undefined {
    return this.uri;
  }
}
