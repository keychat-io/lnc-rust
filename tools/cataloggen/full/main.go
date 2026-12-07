// Generate the complete LND descriptor and its known Lightning Terminal permissions.
package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/lightninglabs/lightning-terminal/perms"
	_ "github.com/lightningnetwork/lnd/lnrpc/lnclipb"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
)

type operation struct {
	Entity string `json:"entity"`
	Action string `json:"action"`
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: go run GENERATOR UPSTREAM_LNRPC_DIR OUTPUT_DIR")
		os.Exit(2)
	}
	if err := generate(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func generate(source, output string) error {
	manager, err := perms.NewManager(true)
	if err != nil {
		return err
	}
	descriptors := new(descriptorpb.FileDescriptorSet)
	permissions := make(map[string][]operation)
	methodCount := 0
	err = filepath.WalkDir(source, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || filepath.Ext(path) != ".proto" {
			return err
		}
		relative, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		file, err := protoregistry.GlobalFiles.FindFileByPath(filepath.ToSlash(relative))
		if err != nil {
			return fmt.Errorf("no compiled LND descriptor for %s: %w", relative, err)
		}
		part := protodesc.ToFileDescriptorProto(file)
		part.SourceCodeInfo = nil
		descriptors.File = append(descriptors.File, part)
		for _, service := range part.Service {
			for _, method := range service.Method {
				methodCount++
				uri := fmt.Sprintf("/%s.%s/%s", part.GetPackage(), service.GetName(), method.GetName())
				if ops, known := manager.URIPermissions(uri); known {
					permissions[uri] = make([]operation, 0, len(ops))
					for _, op := range ops {
						permissions[uri] = append(permissions[uri], operation{op.Entity, op.Action})
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if _, err := protodesc.NewFiles(descriptors); err != nil {
		return err
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(descriptors)
	if err != nil {
		return err
	}
	grants, err := json.Marshal(permissions)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(output, "lnd_rpc.protoset"), raw, 0644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(output, "lnd_rpc_permissions.json"), append(grants, '\n'), 0644); err != nil {
		return err
	}
	fmt.Printf("%d descriptors, %d RPCs, %d permission entries\n", len(descriptors.File), methodCount, len(permissions))
	return nil
}
