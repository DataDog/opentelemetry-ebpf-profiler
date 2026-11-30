// burner keeps the CPU busy in burnA functions, then in burnB functions once a trigger file exists.
package main

import (
	"fmt"
	"os"
)

var sink uint64

//go:noinline
func burnA00() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963407
	}
	sink = x
}

//go:noinline
func burnA01() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963409
	}
	sink = x
}

//go:noinline
func burnA02() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963411
	}
	sink = x
}

//go:noinline
func burnA03() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963413
	}
	sink = x
}

//go:noinline
func burnA04() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963415
	}
	sink = x
}

//go:noinline
func burnA05() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963417
	}
	sink = x
}

//go:noinline
func burnA06() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963419
	}
	sink = x
}

//go:noinline
func burnA07() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963421
	}
	sink = x
}

//go:noinline
func burnA08() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963423
	}
	sink = x
}

//go:noinline
func burnA09() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963425
	}
	sink = x
}

//go:noinline
func burnA10() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963427
	}
	sink = x
}

//go:noinline
func burnA11() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963429
	}
	sink = x
}

//go:noinline
func burnA12() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963431
	}
	sink = x
}

//go:noinline
func burnA13() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963433
	}
	sink = x
}

//go:noinline
func burnA14() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963435
	}
	sink = x
}

//go:noinline
func burnA15() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963437
	}
	sink = x
}

//go:noinline
func burnA16() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963439
	}
	sink = x
}

//go:noinline
func burnA17() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963441
	}
	sink = x
}

//go:noinline
func burnA18() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963443
	}
	sink = x
}

//go:noinline
func burnA19() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963445
	}
	sink = x
}

//go:noinline
func burnA20() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963447
	}
	sink = x
}

//go:noinline
func burnA21() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963449
	}
	sink = x
}

//go:noinline
func burnA22() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963451
	}
	sink = x
}

//go:noinline
func burnA23() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963453
	}
	sink = x
}

//go:noinline
func burnA24() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963455
	}
	sink = x
}

//go:noinline
func burnA25() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963457
	}
	sink = x
}

//go:noinline
func burnA26() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963459
	}
	sink = x
}

//go:noinline
func burnA27() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963461
	}
	sink = x
}

//go:noinline
func burnA28() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963463
	}
	sink = x
}

//go:noinline
func burnA29() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963465
	}
	sink = x
}

//go:noinline
func burnA30() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963467
	}
	sink = x
}

//go:noinline
func burnA31() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963469
	}
	sink = x
}

//go:noinline
func burnA32() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963471
	}
	sink = x
}

//go:noinline
func burnA33() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963473
	}
	sink = x
}

//go:noinline
func burnA34() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963475
	}
	sink = x
}

//go:noinline
func burnA35() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963477
	}
	sink = x
}

//go:noinline
func burnA36() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963479
	}
	sink = x
}

//go:noinline
func burnA37() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963481
	}
	sink = x
}

//go:noinline
func burnA38() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963483
	}
	sink = x
}

//go:noinline
func burnA39() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888963485
	}
	sink = x
}

//go:noinline
func burnB00() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964407
	}
	sink = x
}

//go:noinline
func burnB01() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964409
	}
	sink = x
}

//go:noinline
func burnB02() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964411
	}
	sink = x
}

//go:noinline
func burnB03() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964413
	}
	sink = x
}

//go:noinline
func burnB04() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964415
	}
	sink = x
}

//go:noinline
func burnB05() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964417
	}
	sink = x
}

//go:noinline
func burnB06() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964419
	}
	sink = x
}

//go:noinline
func burnB07() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964421
	}
	sink = x
}

//go:noinline
func burnB08() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964423
	}
	sink = x
}

//go:noinline
func burnB09() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964425
	}
	sink = x
}

//go:noinline
func burnB10() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964427
	}
	sink = x
}

//go:noinline
func burnB11() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964429
	}
	sink = x
}

//go:noinline
func burnB12() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964431
	}
	sink = x
}

//go:noinline
func burnB13() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964433
	}
	sink = x
}

//go:noinline
func burnB14() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964435
	}
	sink = x
}

//go:noinline
func burnB15() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964437
	}
	sink = x
}

//go:noinline
func burnB16() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964439
	}
	sink = x
}

//go:noinline
func burnB17() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964441
	}
	sink = x
}

//go:noinline
func burnB18() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964443
	}
	sink = x
}

//go:noinline
func burnB19() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964445
	}
	sink = x
}

//go:noinline
func burnB20() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964447
	}
	sink = x
}

//go:noinline
func burnB21() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964449
	}
	sink = x
}

//go:noinline
func burnB22() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964451
	}
	sink = x
}

//go:noinline
func burnB23() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964453
	}
	sink = x
}

//go:noinline
func burnB24() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964455
	}
	sink = x
}

//go:noinline
func burnB25() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964457
	}
	sink = x
}

//go:noinline
func burnB26() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964459
	}
	sink = x
}

//go:noinline
func burnB27() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964461
	}
	sink = x
}

//go:noinline
func burnB28() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964463
	}
	sink = x
}

//go:noinline
func burnB29() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964465
	}
	sink = x
}

//go:noinline
func burnB30() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964467
	}
	sink = x
}

//go:noinline
func burnB31() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964469
	}
	sink = x
}

//go:noinline
func burnB32() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964471
	}
	sink = x
}

//go:noinline
func burnB33() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964473
	}
	sink = x
}

//go:noinline
func burnB34() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964475
	}
	sink = x
}

//go:noinline
func burnB35() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964477
	}
	sink = x
}

//go:noinline
func burnB36() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964479
	}
	sink = x
}

//go:noinline
func burnB37() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964481
	}
	sink = x
}

//go:noinline
func burnB38() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964483
	}
	sink = x
}

//go:noinline
func burnB39() {
	x := sink
	for i := 0; i < 2000000; i++ {
		x = x*6364136223846793005 + 1442695040888964485
	}
	sink = x
}

var fnsA = []func(){burnA00, burnA01, burnA02, burnA03, burnA04, burnA05, burnA06, burnA07, burnA08, burnA09, burnA10, burnA11, burnA12, burnA13, burnA14, burnA15, burnA16, burnA17, burnA18, burnA19, burnA20, burnA21, burnA22, burnA23, burnA24, burnA25, burnA26, burnA27, burnA28, burnA29, burnA30, burnA31, burnA32, burnA33, burnA34, burnA35, burnA36, burnA37, burnA38, burnA39}
var fnsB = []func(){burnB00, burnB01, burnB02, burnB03, burnB04, burnB05, burnB06, burnB07, burnB08, burnB09, burnB10, burnB11, burnB12, burnB13, burnB14, burnB15, burnB16, burnB17, burnB18, burnB19, burnB20, burnB21, burnB22, burnB23, burnB24, burnB25, burnB26, burnB27, burnB28, burnB29, burnB30, burnB31, burnB32, burnB33, burnB34, burnB35, burnB36, burnB37, burnB38, burnB39}

func main() {
	trigger := os.Args[1]
	fns := fnsA
	phaseB := false
	for {
		if !phaseB {
			if _, err := os.Stat(trigger); err == nil {
				phaseB, fns = true, fnsB
				fmt.Println("burner: switched to burnB")
			}
		}
		for _, f := range fns {
			f()
		}
	}
}
