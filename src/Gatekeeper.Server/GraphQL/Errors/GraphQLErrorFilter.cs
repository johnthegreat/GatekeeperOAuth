using HotChocolate;
using KeyNotFoundException = System.Collections.Generic.KeyNotFoundException;

namespace Gatekeeper.Server.GraphQL.Errors;

/// <summary>
/// Maps exceptions to GraphQL errors with RFC 7807-compatible extensions.
/// </summary>
public sealed class GraphQLErrorFilter : IErrorFilter
{
    private readonly ILogger<GraphQLErrorFilter> _logger;

    public GraphQLErrorFilter(ILogger<GraphQLErrorFilter> logger)
    {
        _logger = logger;
    }

    public IError OnError(IError error)
    {
        if (error.Exception is null)
            return error;

        _logger.LogError(error.Exception, "GraphQL execution error: {Message}", error.Exception.Message);

        return error.Exception switch
        {
            KeyNotFoundException => ErrorBuilder.FromError(error)
                .SetMessage("The requested resource was not found.")
                .SetCode("NOT_FOUND")
                .SetExtension("status", 404)
                .RemoveException()
                .Build(),

            UnauthorizedAccessException => ErrorBuilder.FromError(error)
                .SetMessage("You are not authorized to perform this action.")
                .SetCode("UNAUTHORIZED")
                .SetExtension("status", 403)
                .RemoveException()
                .Build(),

            ArgumentException argEx => ErrorBuilder.FromError(error)
                .SetMessage(argEx.Message)
                .SetCode("VALIDATION_ERROR")
                .SetExtension("status", 400)
                .RemoveException()
                .Build(),

            InvalidOperationException opEx => ErrorBuilder.FromError(error)
                .SetMessage(opEx.Message)
                .SetCode("CONFLICT")
                .SetExtension("status", 409)
                .RemoveException()
                .Build(),

            _ => ErrorBuilder.FromError(error)
                .SetMessage("An unexpected error occurred.")
                .SetCode("INTERNAL_SERVER_ERROR")
                .SetExtension("status", 500)
                .RemoveException()
                .Build()
        };
    }
}
