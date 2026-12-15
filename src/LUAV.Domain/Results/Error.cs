namespace LUAV.Domain.Results;

/// <summary>A machine-readable error code with a human-readable message.</summary>
/// <param name="Code">Stable dotted code, e.g. <c>scan.path.not_rooted</c>. Callers branch on this, never on the message.</param>
/// <param name="Message">Explanation for logs and users. Must not contain secrets.</param>
public sealed record Error(string Code, string Message)
{
    /// <summary>Creates a validation error.</summary>
    public static Error Validation(string code, string message) => new(code, message);
}