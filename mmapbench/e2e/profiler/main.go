// e2eprofiler runs the collector profiling receiver and prints the burner functions
// present in each report.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/consumer/xconsumer"
	"go.opentelemetry.io/collector/pdata/pprofile"
	"go.opentelemetry.io/collector/receiver/receivertest"
	"go.uber.org/zap"

	"go.opentelemetry.io/ebpf-profiler/collector"
	"go.opentelemetry.io/ebpf-profiler/collector/config"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()

	consumer, err := xconsumer.NewProfiles(func(_ context.Context, pd pprofile.Profiles) error {
		st := pd.Dictionary().StringTable()
		a, b := 0, 0
		for i := 0; i < st.Len(); i++ {
			switch s := st.At(i); {
			case strings.HasPrefix(s, "main.burnA"):
				a++
			case strings.HasPrefix(s, "main.burnB"):
				b++
			}
		}
		fmt.Printf("%s report: burnA functions %d, burnB functions %d\n",
			time.Now().Format("15:04:05"), a, b)
		return nil
	})
	if err != nil {
		panic(err)
	}

	typ, _ := component.NewType("profiling")
	rs := receivertest.NewNopSettings(typ)
	if rs.Logger, err = zap.NewProduction(); err != nil {
		panic(err)
	}
	cfg := collector.NewFactory().CreateDefaultConfig().(*config.Config)
	cfg.ReporterInterval = 2 * time.Second

	r, err := collector.BuildProfilesReceiver()(ctx, rs, cfg, consumer)
	if err != nil {
		fmt.Fprintln(os.Stderr, "create:", err)
		os.Exit(1)
	}
	if err := r.Start(ctx, componenttest.NewNopHost()); err != nil {
		fmt.Fprintln(os.Stderr, "start:", err)
		os.Exit(1)
	}
	fmt.Println("profiler started")
	<-ctx.Done()
	_ = r.Shutdown(context.Background())
}
