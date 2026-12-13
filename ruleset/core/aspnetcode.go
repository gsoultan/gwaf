// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package core

import (
	"github.com/gsoultan/gwaf/rules"
	"github.com/gsoultan/gwaf/rules/op"
)

// aspNetCodeInPath reports ASP.NET server-side source in a request path.
//
// # The probe this answers
//
// The NemesIIS probe, seen against an IIS/WSUS origin on 2026-12-12, puts VB.NET
// in the path behind a cookieless-session segment:
//
//	/wsuscontent/(X(A))/:",1) #If P=0 End Sub Shared Sub New
//	  Dim r=HttpContext.Current.Response r.Write("NEMESIIS-R") ...
//	  #Const P=1 #EndIf '.../.../Windows/WinSxS/.../default.aspx/...
//
// If the origin ever compiles that text, the conditional compilation closes the
// generated method early and a static constructor writes "NEMESIIS-RCE:" and the
// machine name: a code-execution check that needs no shell and no file write.
// detect/ssti does not read it, because it is not a template expression, and the
// shell detector does not, because it names no command.
//
// # Why a path, and why these tokens
//
// The tokens are code shapes, not names. .NET API documentation puts the
// namespaces in its URLs -- "/dotnet/api/system.web.httpcontext.current",
// "/dotnet/api/system.environment.machinename" -- so a namespace on its own is
// an ordinary path. What documentation does not produce is the response object
// reached through the current context, a call to Response.Write, a compiler
// directive (a "#" reaches a path only percent-encoded, because a client sends
// a fragment nowhere), or an ASP code block opener.
//
// The rule reads the path only. Query and body values are where developer
// forums carry code samples, and a sample is not an attack; a path is not where
// anyone posts one.
func aspNetCodeInPath() rules.Operator {
	return op.ContainsAny(
		// The response object of the executing request.
		"httpcontext.current.response",
		"response.write(",
		// VB.NET and C# conditional compilation.
		"#if ", "#endif", "#const ",
		// Classic ASP and Web Forms code blocks.
		"<%@", "<%=", "<%#", "runat=\"server",
	)
}
